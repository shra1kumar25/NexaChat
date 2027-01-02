import logging

logging.basicConfig(
    level=logging.ERROR,
    format="%(levelname)s: %(message)s"
)

logger = logging.getLogger(__name__)

try:
    employee = {
        "name": "Rahul",
        "age": 25
    }

    print(employee["salary"])

except KeyError:
    logger.error("Employee key not found", exc_info=True)
