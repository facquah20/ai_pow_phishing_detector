

import re



class EmailClassifier:
    """
    Class for classifying emails as phishing or not using a machine learning model.
    """
    
    def __init__(self, model):
        self.model = model

    def classify(self, header, message_body):
        """
        Classifies the email as phishing or not using the machine learning model.
        Args:
            header (dict): The email header.
            message_body (str): The email message body.
        Returns:
            bool: True if the email is classified as phishing, False otherwise.
        """

        """Sends structured email data to the LLM and demands a JSON analysis response."""
    
        system_prompt = (
            "You are an expert cybersecurity AI specialized in email threat analysis. "
            "Analyze the provided email metadata, headers, and body context. "
            "Evaluate the following high-risk indicators:\n"
            "1. Mismatched 'From' and 'Reply-To' addresses.\n"
            "2. Authentication failure strings (spf=fail, dkim=fail, dmarc=fail) in headers.\n"
            "3. Links in the body pointing to suspicious or non-brand domains.\n"
            "4. High-urgency language, threats of account closure, or requests for credentials.\n\n"
            "You must respond ONLY with a raw JSON object matching this exact schema:\n"
            "{\n"
            '  "is_phishing": true/false,\n'
            '  "risk_score": 0.0 to 1.0,\n'
            '  "confidence_score": 0.0 to 1.0,\n'
            '  "red_flags": ["list", "of", "discovered", "anomalies"],\n'
            '  "brief_justification": "One sentence summary explanation."\n'
            "}"
        )
        # Placeholder for machine learning model prediction
        # In practice, you would use your trained model to predict
        # For example:
        features = self.extract_features(header, message_body)
        prediction = self.model.predict(features)

        
    def extract_features(self, header, message_body):   
        """
        Extracts features from the email header and message body for classification.
        Args:
            header (dict): The email header.
            message_body (str): The email message body.
        Returns:
            dict: A dictionary of extracted features.
        """     
        features = {}
        # Example feature extraction (you can customize this based on your model's requirements)
        features['subject_length'] = len(header.get('Subject', ''))
        features['body_length'] = len(message_body)
        features['has_links'] = int(bool(re.search(r'http[s]?://', message_body)))
        features['has_attachments'] = int('attachment' in header.get('Content-Disposition', '').lower())
        return features 