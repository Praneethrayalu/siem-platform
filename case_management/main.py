from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from config import settings, logger

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Enterprise SIEM/SOAR Case Management API"
)

# Set up CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.on_event("startup")
async def startup_event():
    logger.info("Starting up SIEM/SOAR Case Management API")

@app.on_event("shutdown")
async def shutdown_event():
    logger.info("Shutting down SIEM/SOAR Case Management API")

from case_management.routers import auth, incidents

app.include_router(auth.router, prefix=f"{settings.API_V1_STR}/auth", tags=["auth"])
app.include_router(incidents.router, prefix=f"{settings.API_V1_STR}/incidents", tags=["incidents"])

@app.get("/health")
def health_check():
    return {"status": "ok", "version": settings.VERSION}
