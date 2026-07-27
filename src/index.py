from phishing_detector.email_extractor import EmailExtractor

print("This is the main entry point of the phishing detector application.")

print("Enter your email credentials to connect to your email account and fetch emails for phishing detection.")

print("Please ensure you have enabled IMAP access in your email settings and use an app-specific password if required.")

email_address = input("Enter your email address: ")
password = input("Enter your email password: ")

print(f"Using email address: {email_address}")
print(f"Using password: {password.replace(password, '*' * len(password))}")  # Mask the password for security

HOST = ' '
PORT = 465
try:
    email_extractor = EmailExtractor(email_address, password, HOST, PORT)
    emails = email_extractor.fetch_emails()
    print(f"Fetched {len(emails)} emails from the inbox.")  
except Exception as e:
    print(f"An error occurred while fetching emails: {e}")  
