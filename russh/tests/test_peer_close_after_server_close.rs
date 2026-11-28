use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::server::{self, Auth, Msg, Server as _, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, ChannelMsg, client};
use ssh_key::PrivateKey;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::timeout;

/// A channel the server closes first is still answered by the client's own CHANNEL_CLOSE. That
/// close must reach `Handler::channel_close` and free the session's entry for the channel, or a
/// connection that runs many short commands grows without bound.
#[tokio::test]
async fn the_peers_close_of_a_channel_the_server_closed_first_reaches_the_handler()
-> Result<(), anyhow::Error> {
    let _ = env_logger::try_init();
    let (closed_tx, mut closed_rx) = mpsc::unbounded_channel();
    let addr = start_server(closed_tx).await?;
    let session = connect(addr).await?;

    const COMMANDS: usize = 5;
    for _ in 0..COMMANDS {
        let mut channel = session.channel_open_session().await?;
        timeout(Duration::from_secs(5), async {
            while let Some(msg) = channel.wait().await {
                if let ChannelMsg::Close = msg {
                    break;
                }
            }
        })
        .await
        .expect("the server closes the channel");
        let _ = channel.close().await;

        timeout(Duration::from_secs(5), closed_rx.recv())
            .await
            .expect("handler.channel_close ran for the channel the server closed first")
            .expect("server alive");
    }
    Ok(())
}

async fn start_server(
    closed: mpsc::UnboundedSender<ChannelId>,
) -> Result<SocketAddr, anyhow::Error> {
    let config = Arc::new(server::Config {
        keys: vec![PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap()],
        ..Default::default()
    });
    let socket = TcpListener::bind(("127.0.0.1", 0)).await?;
    let addr = socket.local_addr()?;
    let mut server = Server { closed };
    tokio::spawn(async move { server.run_on_socket(config, &socket).await });
    Ok(addr)
}

async fn connect(addr: SocketAddr) -> Result<client::Handle<Client>, anyhow::Error> {
    let config = Arc::new(client::Config::default());
    let mut session = client::connect(config, addr, Client).await?;
    let key = Arc::new(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
    let auth = session
        .authenticate_publickey("user", PrivateKeyWithHashAlg::new(key, None))
        .await?;
    assert!(auth.success(), "authentication failed");
    Ok(session)
}

#[derive(Clone)]
struct Server {
    closed: mpsc::UnboundedSender<ChannelId>,
}

impl server::Server for Server {
    type Handler = Self;

    fn new_client(&mut self, _: Option<SocketAddr>) -> Self::Handler {
        self.clone()
    }
}

impl server::Handler for Server {
    type Error = anyhow::Error;

    async fn auth_publickey(
        &mut self,
        _: &str,
        _: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        tokio::spawn(async move {
            let _ = channel.close().await;
        });
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = self.closed.send(channel);
        Ok(())
    }
}

struct Client;

impl client::Handler for Client {
    type Error = anyhow::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}
