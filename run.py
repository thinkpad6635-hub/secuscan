"""Development entry point: starts the SecuScan Flask server.

The bind address comes from the HOST and PORT environment variables (or .env),
defaulting to 127.0.0.1:5000.
"""

import os

from backend.app import create_app
from backend.app.serving import SecuScanRequestHandler

app = create_app()


if __name__ == "__main__":
    app.run(
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "5000")),
        debug=app.config.get("DEBUG", False),
        request_handler=SecuScanRequestHandler,
    )
