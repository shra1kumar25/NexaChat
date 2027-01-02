import logging

logging.basicConfig(
    level=logging.ERROR,
    format="%(levelname)s: %(message)s"
)

logger = logging.getLogger(__name__)

try:
    age = int("twenty")
except ValueError:
    logger.error("Invalid age value", exc_info=True)
