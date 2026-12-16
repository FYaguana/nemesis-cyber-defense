"""
router_alertas.py -- Consulta de alertas recientes y etiquetado humano de
capturas reales (la base del aprendizaje activo / reentrenamiento).
"""

from fastapi import APIRouter, Request, Depends, HTTPException, Response

from app.nucleo.seguridad import requiere_sesion_autenticada, SesionUsuario
from app.motor.base_datos import (
    obtener_alertas_recientes, etiquetar_captura, contar_capturas, obtener_resumen_validacion,
    obtener_detalle_capturas,
)

CLASES_VALIDAS = ("NORMAL", "DoS", "Probe", "R2L", "U2R")

enrutador = APIRouter(prefix="/api/alertas", tags=["Alertas"],
                       dependencies=[Depends(requiere_sesion_autenticada)])


@enrutador.get("")
async def listar_alertas_recientes(limite: int = 50):
    return obtener_alertas_recientes(limite)


@enrutador.post("/capturas/{captura_id}/etiquetar")
async def etiquetar_captura_real(
    captura_id: int, peticion: Request, sesion: SesionUsuario = Depends(requiere_sesion_autenticada)
):
    cuerpo = await peticion.json()
    etiqueta = cuerpo.get("etiqueta")
    if etiqueta not in CLASES_VALIDAS:
        raise HTTPException(400, "Etiqueta inválida.")
    etiquetar_captura(captura_id, etiqueta, sesion.email)
    return {"ok": True}


@enrutador.get("/capturas/estadisticas")
async def estadisticas_capturas_reales():
    return contar_capturas()


@enrutador.get("/capturas/validacion")
async def validacion_trafico_real():
    """Resumen CUANTITATIVO de la validación con tráfico real (Sección 5.3 de la tesis):
    total de flujos, duración de la captura, dispositivos y destinos distintos, distribución
    por clase, serie temporal por minuto (para graficar los picos) y, si hay etiquetas
    humanas, una matriz de verdad de terreno parcial."""
    return obtener_resumen_validacion()


@enrutador.get("/capturas/validacion/csv")
async def validacion_trafico_real_csv():
    """Serie temporal por minuto en CSV, lista para graficar en el documento de tesis."""
    resumen = obtener_resumen_validacion()
    lineas = ["minuto,total_flujos,flujos_no_normales"]
    for punto in resumen.get("serie_temporal", []):
        lineas.append(f"{punto['minuto']},{punto['total']},{punto['no_normal']}")
    return Response("\n".join(lineas) + "\n", media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="validacion_trafico_real.csv"'})


@enrutador.get("/reporte/csv")
async def reporte_detecciones_csv(horas: float = 0, solo_anomalas: bool = False):
    """Reporte en CSV con el detalle de cada conexión real capturada: IP de
    origen y destino, puerto, dispositivo y clasificación. Es el reporte que
    un analista descarga desde el Centro de Alertas para revisar y bloquear
    direcciones en el firewall u otras consolas."""
    detalle = obtener_detalle_capturas(horas=horas, solo_anomalas=solo_anomalas)
    columnas = ["fecha_hora", "clase_detectada", "confianza_pct", "ip_origen", "ip_destino",
                "puerto_destino", "protocolo", "servicio", "dispositivo_origen", "origen_captura",
                "confirmado_por_analista", "confirmado_cuando", "confirmado_quien"]
    lineas = [",".join(columnas)]
    for fila in detalle:
        lineas.append(",".join(str(fila.get(c, "")).replace(",", ";") for c in columnas))
    return Response("\n".join(lineas) + "\n", media_type="text/csv",
                     headers={"Content-Disposition": 'attachment; filename="reporte_detecciones.csv"'})
