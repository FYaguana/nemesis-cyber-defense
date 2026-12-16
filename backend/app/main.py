"""
main.py -- Punto de entrada de la aplicación backend.

Responsabilidad única: crear la instancia de FastAPI, configurar CORS
(porque ahora el frontend vive en otro contenedor/origen), inicializar
recursos al arrancar (base de datos, monitoreo automático), y montar
los routers. No contiene lógica de negocio ni de infraestructura -- eso
vive en app/servicios y app/repositorios.
"""

import os
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone

INICIO_SERVIDOR = datetime.now(timezone.utc)

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.routers import (
    router_ia, router_autenticacion, router_usuarios,
    router_monitoreo, router_alertas, router_modelos, router_analizador,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [NEMESIS] %(message)s")
logger = logging.getLogger("nemesis.main")

ORIGENES_PERMITIDOS = os.environ.get("ORIGENES_FRONTEND_PERMITIDOS", "http://localhost:5173").split(",")


@asynccontextmanager
async def ciclo_de_vida(aplicacion: FastAPI):
    """Reemplaza el patrón deprecado @app.on_event('startup'). Corre una
    vez al arrancar el servidor, antes de aceptar el primer request."""
    from app.motor.base_datos import init_db
    from app.nucleo.configuracion import URL_FRONTEND
    from app.nucleo.gestor_sesiones import cuentas_demo_habilitadas
    init_db()
    logger.info("Base de datos inicializada.")

    if cuentas_demo_habilitadas():
        logger.warning("ATENCIÓN: NEMESIS_CUENTAS_DEMO=true. Las cuentas demo (código MFA fijo, "
                       "sin contraseña) están HABILITADAS. Usarlas solo en desarrollo o en una "
                       "demostración controlada; NO dejarlas activas en un sistema expuesto a internet.")

    # Primer Administrador real (reemplaza a la cuenta demo en producción).
    correo_admin = os.environ.get("NEMESIS_ADMIN_EMAIL", "").strip()
    if correo_admin:
        try:
            from app.motor.gestion_usuarios import asegurar_administrador_inicial
            asegurar_administrador_inicial(
                correo_admin, os.environ.get("NEMESIS_ADMIN_NOMBRE", "Administrador"), URL_FRONTEND)
        except Exception as error:
            logger.error("No se pudo preparar el administrador inicial: %s", error)

    try:
        from app.motor.captura_red import obtener_gestor_captura, _autoinicio_habilitado
        if _autoinicio_habilitado():
            gestor = obtener_gestor_captura()
            ok, mensaje = gestor.iniciar_continuo()
            if ok:
                logger.info("Monitoreo de red real iniciado automáticamente (backend=%s)", gestor.backend_actual)
            else:
                logger.warning("Monitoreo de red real no se pudo iniciar automáticamente: %s", mensaje)
                logger.warning("Configuralo una vez desde el panel de Monitoreo de Red.")
        else:
            logger.info("Autoinicio del monitoreo DESACTIVADO (entorno cloud o NEMESIS_MONITOREO_AUTOINICIO=false): "
                        "un contenedor en la nube solo vería su propia red interna. Iniciarlo manualmente si se desea.")
    except Exception as error:
        logger.warning("Aviso: el monitoreo automático no se pudo iniciar (%s). "
                        "El resto del sistema funciona con normalidad.", error)

    yield  # la aplicación queda corriendo acá

    logger.info("Apagando Nemesis Cyber Defense...")


def crear_aplicacion() -> FastAPI:
    aplicacion = FastAPI(
        title="Nemesis Cyber Defense - API",
        version="3.0.0",
        description="Backend de detección de intrusiones con IA (arquitectura backend/frontend separados).",
        lifespan=ciclo_de_vida,
    )

    aplicacion.add_middleware(
        CORSMiddleware,
        allow_origins=ORIGENES_PERMITIDOS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    aplicacion.include_router(router_autenticacion.enrutador)
    aplicacion.include_router(router_usuarios.enrutador)
    aplicacion.include_router(router_monitoreo.enrutador)
    aplicacion.include_router(router_alertas.enrutador)
    aplicacion.include_router(router_modelos.enrutador)
    aplicacion.include_router(router_analizador.enrutador)
    aplicacion.include_router(router_ia.enrutador)

    @aplicacion.get("/api/salud")
    async def salud():
        """Indicador de disponibilidad del backend (Sección 5.6, SLA de
        disponibilidad). No depende del frontend ni de una sesión iniciada:
        si el dashboard deja de responder, este endpoint sigue disponible
        y permite comprobar, desde afuera, que el motor de detección y la
        base de datos siguen funcionando."""
        from app.motor.base_datos import contar_capturas
        from app.motor.captura_red import obtener_gestor_captura
        ahora = datetime.now(timezone.utc)
        activo_desde_segundos = (ahora - INICIO_SERVIDOR).total_seconds()
        try:
            capturas = contar_capturas()
            bd_disponible = True
        except Exception:
            capturas = None
            bd_disponible = False
        try:
            monitoreo_activo = obtener_gestor_captura().activa
        except Exception:
            monitoreo_activo = False
        return {
            "estado": "operativo" if bd_disponible else "degradado",
            "version": aplicacion.version,
            "hora_servidor_utc": ahora.isoformat(timespec="seconds"),
            "activo_desde_segundos": round(activo_desde_segundos, 1),
            "base_de_datos_disponible": bd_disponible,
            "monitoreo_de_red_activo": monitoreo_activo,
            "capturas_totales": capturas,
        }

    return aplicacion


app = crear_aplicacion()

