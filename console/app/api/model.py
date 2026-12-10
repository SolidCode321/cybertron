"""``GET /model``: which Tier 2/3 models this console process has loaded."""

from typing import Any

from fastapi import APIRouter, Depends

from app.api.deps import get_current_user
from app.detection.models import ModelBundle, get_model_bundle
from app.models import User

router = APIRouter(tags=["model"])


@router.get("/model")
def model_info(
    _user: User = Depends(get_current_user),
    bundle: ModelBundle = Depends(get_model_bundle),
) -> dict[str, Any]:
    return bundle.info()
