# Términos de dominio compartidos entre la interfaz web y (más adelante) las notificaciones.

## Statuses
status-open = Abiertas
status-resolved = Resueltas
status-notice = Avisos

## Natures (plural / category labels)
nature-outage = Caídas
nature-degradation = Degradación
nature-security = Seguridad
nature-vulnerability = Vulnerabilidades
nature-update = Actualizaciones
nature-task = Tareas

## Natures (counted nouns for summaries)
nature-outage-count = { $count ->
    [one] { $count } caída
   *[other] { $count } caídas
}
nature-degradation-count = { $count ->
    [one] { $count } degradación
   *[other] { $count } degradaciones
}
nature-security-count = { $count ->
    [one] { $count } alerta de seguridad
   *[other] { $count } alertas de seguridad
}
nature-vulnerability-count = { $count ->
    [one] { $count } alerta de vulnerabilidad
   *[other] { $count } alertas de vulnerabilidad
}
nature-update-count = { $count ->
    [one] { $count } actualización
   *[other] { $count } actualizaciones
}
nature-task-count = { $count ->
    [one] { $count } alerta de tarea
   *[other] { $count } alertas de tarea
}

## Natures (bare plural names for "No outages, ..." sentences)
nature-outage-plural = caídas
nature-degradation-plural = degradaciones
nature-security-plural = alertas de seguridad
nature-vulnerability-plural = alertas de vulnerabilidad
nature-update-plural = actualizaciones
nature-task-plural = alertas de tarea

## Severities
severity-critical = Crítica
severity-warning = Advertencia
severity-info = Info

## What an alert is about
subject-server = Servidor
subject-site = Sitio web
subject-image = Imagen
subject-repository = Repositorio
subject-address = Dirección
subject-advisory = Vulnerabilidad

## Durations and relative time
duration-seconds = { $s } s
duration-minutes = { $m } min
duration-hours-minutes = { $h } h { $m } min
duration-days-hours = { $d } d { $h } h
time-ago = hace { $duration }
time-range-to = { $start } a { $end }
time-range-to-now = { $start } hasta ahora
time-since = Desde el { $at }
time-until = Hasta el { $at }

## Incident state phrases
state-notice = Aviso
state-open-for = Abierta desde hace { $duration }
state-closed-quiet = Cerrada: sin noticias durante { $duration }
state-resolved-after = Resuelta tras { $duration }
state-acknowledged-by = { $who } está en ello
state-silenced-until = Silenciada por { $by } hasta el { $at }
state-silenced-end = Silenciada por { $by } hasta que termine
state-escalated-as = Escalada: volvió como { $severity }
state-continued-as = Continuó: volvió como { $severity }

## Time windows
range-24h = 24 horas
range-7d = 7 días
range-30d = 30 días
range-90d = 90 días

## Generic labels
common-unknown = Desconocido
common-somebody = Alguien
common-now = Ahora
common-more-count = y { $count } más
