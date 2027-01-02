import logging

logging.basicConfig(
    level=logging.ERROR,
    format="%(levelname)s: %(message)s"
)

logger = logging.getLogger(__name__)

try:
    numbers = [10, 20, 30]
    print(numbers[5])
except IndexError:
    logger.error("List index not found", exc_info=True)
