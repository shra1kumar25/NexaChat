import logging

logging.basicConfig(
    level=logging.ERROR,
    format="%(levelname)s: %(message)s"
)

logger = logging.getLogger(__name__)

try:
    with open("missing_file.txt", "r") as file:
        content = file.read()

except FileNotFoundError:
    logger.error("Requested file not found", exc_info=True)
