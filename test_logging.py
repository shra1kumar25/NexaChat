
from logging_config import (
    app_logger,
    auth_logger,
    message_logger,
    security_logger,
)


def test_application_logging():
    app_logger.info("NexaChat application started")


def test_authentication_logging():
    auth_logger.info("User login successful")


def test_message_logging():
    message_logger.info("Message sent successfully")


def test_security_logging():
    security_logger.warning("Suspicious file detected")
