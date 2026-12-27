//! Through any mail server.

use std::time::Duration;

use async_trait::async_trait;
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{
        MultiPart,
        header::{HeaderName, HeaderValue},
    },
    transport::smtp::authentication::Credentials,
};

use super::{Letter, Sender};
use crate::{
    channels::ChannelError,
    settings::{Security, SmtpConfig},
};

pub struct Smtp {
    transport: AsyncSmtpTransport<Tokio1Executor>,
}

impl Smtp {
    pub fn new(config: &SmtpConfig) -> Result<Self, String> {
        type Transport = AsyncSmtpTransport<Tokio1Executor>;
        let mut builder = match config.security {
            Security::Starttls => Transport::starttls_relay(&config.host),
            Security::Tls => Transport::relay(&config.host),
            Security::None => Ok(Transport::builder_dangerous(&config.host)),
        }
        .map_err(|error| format!("`smtp`: {error}"))?
        .timeout(Some(Duration::from_secs(15)));
        if let Some(port) = config.port {
            builder = builder.port(port);
        }
        if let (Some(username), Some(password)) = (&config.username, &config.password) {
            let password = password.expose().to_owned();
            builder = builder.credentials(Credentials::new(username.clone(), password));
        }
        Ok(Self {
            transport: builder.build(),
        })
    }
}

#[async_trait]
impl Sender for Smtp {
    async fn send(&self, letter: &Letter) -> Result<(), ChannelError> {
        let message = message(letter).map_err(|e| ChannelError::Failed(e.to_string()))?;
        match self.transport.send(message).await {
            Ok(_) => Ok(()),
            Err(error) => Err(ChannelError::Failed(format!("the mail server: {error}"))),
        }
    }
}

fn message(letter: &Letter) -> Result<Message, lettre::error::Error> {
    let people = &letter.people;
    let mut builder = Message::builder()
        .from(people.from.clone())
        .subject(&letter.subject)
        // One of its own, from the domain that sends.
        .message_id(Some(format!(
            "<{}@{}>",
            &letter.key[..32],
            people.from.email.domain()
        )));
    for to in &people.to {
        builder = builder.to(to.clone());
    }
    for cc in &people.cc {
        builder = builder.cc(cc.clone());
    }
    // Only tells the server: it is taken out of the message.
    for bcc in &people.bcc {
        builder = builder.bcc(bcc.clone());
    }
    for reply_to in &people.reply_to {
        builder = builder.reply_to(reply_to.clone());
    }
    for (name, value) in letter.headers() {
        let name = HeaderName::new_from_ascii_str(name);
        builder = builder.raw_header(HeaderValue::new(name, value.to_owned()));
    }
    builder.multipart(MultiPart::alternative_plain_html(
        letter.text.clone(),
        letter.html.clone(),
    ))
}

#[cfg(test)]
mod tests {
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
        sync::oneshot,
    };

    use super::{super::tests::*, *};

    const LOCAL: &str = "127.0.0.1";

    /// A mail server that takes one connection, does not know TLS, and answers
    /// `reply` to whoever sends to mira@example.com. Returns its port, and what it
    /// was told once the connection ends.
    async fn server(reply: &'static str) -> (u16, oneshot::Receiver<String>) {
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (sender, told) = oneshot::channel();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.split();
            let mut lines = BufReader::new(read).lines();
            let (mut log, mut data) = (String::new(), false);
            write.write_all(b"220 hello\r\n").await.unwrap();
            while let Ok(Some(line)) = lines.next_line().await {
                log += &format!("{line}\n");
                let answer = match line.as_str() {
                    "." => "250 taken",
                    _ if data => continue,
                    "DATA" => "354 go on",
                    "QUIT" => "221 bye",
                    line if line.starts_with("RCPT TO:<mira@") => reply,
                    _ => "250 ok",
                };
                data = line == "DATA";
                write
                    .write_all(format!("{answer}\r\n").as_bytes())
                    .await
                    .unwrap();
            }
            let _ = sender.send(log);
        });
        (port, told)
    }

    fn smtp(port: u16, security: Security) -> Smtp {
        Smtp::new(&SmtpConfig {
            host: LOCAL.into(),
            port: Some(port),
            security,
            username: None,
            password: None,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn sends_one_email_to_all() {
        let (port, told) = server("250 ok").await;
        let letter = letter(&incident());
        let smtp = smtp(port, Security::None);
        smtp.send(&letter).await.unwrap();
        drop(smtp);
        let told = told.await.unwrap();
        let thread = &letter.thread;
        for expected in [
            "MAIL FROM:<alerts@example.com>",
            "RCPT TO:<ops@example.com>",
            "RCPT TO:<mira@example.com>",
            "RCPT TO:<shop@example.com>",
            "RCPT TO:<audit@example.com>",
            "RCPT TO:<archive@example.com>",
            "Cc: shop@example.com",
            "Reply-To: team@example.com",
            "Subject: [outage] Shop is <down>",
            &format!("In-Reply-To: {thread}"),
            &format!("References: {thread}"),
            "Auto-Submitted: auto-generated",
            "Content-Type: multipart/alternative",
        ] {
            assert!(told.contains(expected), "{expected}\n{told}");
        }
        let (_, message) = told.split_once("DATA\n").unwrap();
        for hidden in ["Bcc", "audit@example.com", "archive@example.com", "Archive"] {
            assert!(!message.contains(hidden), "{hidden}\n{message}");
        }
        // Mail programs show the last one that they can.
        assert!(told.find("text/plain").unwrap() < told.find("text/html").unwrap());
    }

    #[tokio::test]
    async fn everybody_can_be_hidden() {
        let (port, told) = server("250 ok").await;
        let mut letter = letter(&incident());
        let people = &mut letter.people;
        people.to.clear();
        people.cc.clear();
        people.reply_to.extend(people.bcc.first().cloned());
        let smtp = smtp(port, Security::None);
        smtp.send(&letter).await.unwrap();
        drop(smtp);
        let told = told.await.unwrap();
        assert_eq!(told.matches("RCPT TO:").count(), 2, "{told}");
        let (_, message) = told.split_once("DATA\n").unwrap();
        assert!(message.contains("Reply-To: team@example.com, audit@example.com"));
        assert!(!message.contains("archive@example.com>"), "{message}");
    }

    #[tokio::test]
    async fn says_why_it_was_refused() {
        let (port, _told) = server("550 no such user").await;
        let result = smtp(port, Security::None).send(&letter(&incident())).await;
        let Err(ChannelError::Failed(why)) = result else {
            panic!("{result:?}")
        };
        assert!(why.contains("no such user"), "{why}");
    }

    #[tokio::test]
    async fn without_tls_it_sends_nothing() {
        let (port, told) = server("250 ok").await;
        let smtp = smtp(port, Security::Starttls);
        let result = smtp.send(&letter(&incident())).await;
        assert!(matches!(result, Err(ChannelError::Failed(_))));
        drop(smtp);
        let told = told.await.unwrap();
        assert!(!told.contains("MAIL FROM"), "{told}");
    }
}
