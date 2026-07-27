import email
import imaplib


class EmailExtractor:
    """
    Class for extracting email header and message body, and classifying emails as phishing or not.
    Attributes:
        email_address (str): The email address to connect to.
        password (str): The password for the email account.
        imap_server (str): The IMAP server address for the email provider.
    Methods:
        fetch_emails(): Fetches emails from the inbox and returns a list of email messages.
        extract_header_and_message(msg): Extracts the header and message body from an email message.
        classify_email(header, message_body): Classifies the email as phishing or not using a machine learning model.   
    """

    def __init__(self, email_address:str, password:str, imap_server:str, port:int=993):
        self.email_address = email_address
        self.password = password
        self.imap_server = imap_server
        self.mail = imaplib.IMAP4_SSL(imap_server, port)
        self.mail.login(email_address, password)
        self.mail.select('inbox')

    def fetch_emails(self):
        """Fetches emails from the inbox and returns a list of email messages."""
        _, data = self.mail.search(None, 'ALL')
        email_ids = data[0].split()
        emails = [] #empty list to store email messages
        for email_id in email_ids:
            _, msg_data = self.mail.fetch(email_id, '(RFC822)')
            raw_email = msg_data[0][1]
            msg = email.message_from_bytes(raw_email)
            emails.append(msg)
        return emails

    def extract_header_and_message(self, msg):
        """Extracts the header and message body from an email message."""
        header = {}
        for key in msg.keys():
            header[key] = msg[key]
        
        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                content_disposition = str(part.get("Content-Disposition"))
                if content_type == "text/plain" and "attachment" not in content_disposition:
                    message_body = part.get_payload(decode=True).decode()
                    break
        else:
            message_body = msg.get_payload(decode=True).decode()
        
        return header, message_body

