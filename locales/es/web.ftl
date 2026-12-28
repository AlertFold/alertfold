# Cadenas de la aplicación web en React.

## Navigation & Shell
nav-areas = Áreas
nav-now = Ahora
nav-alerts = Alertas
nav-trends = Tendencias
nav-setup = Ajustes
nav-open-notice = { $count } abierta{ $count ->
    [one] { "" }
   *[other] s
}
nav-module-unhealthy = No funciona bien
shell-theme-toggle = Cambiar entre modo claro y oscuro
shell-language = Idioma
shell-language-error = No se pudo cambiar el idioma. Recarga la página e inténtalo de nuevo.
shell-dismiss = Cerrar
shell-demo-banner = Esto es una demo: las alertas son inventadas, no se envía nada y se reinicia cada 30 minutos.
shell-offline-banner = Alertfold no responde o tu sesión ha caducado.
shell-offline-snapshot = Así estaban las cosas el { $at }.
shell-reload = Recargar
shell-failing-destinations = Puede que las alertas no estén llegando a { $destinations }.
shell-see-why = Ver por qué

## Not found
not-found-title = Esta página no existe
not-found-link = Ver lo que está abierto ahora

## Common controls
range-label = Rango de tiempo
filters-label = Filtros
filters-clear = Quitar filtros
filters-clear-all = Quitar todo
table-show = Ver como tabla
table-when = Cuándo
table-all = Total
chart-not-known-yet = Aún sin datos

## Actions on an incident
action-ack = Estoy en ello
action-release = Dejar
action-silence = Silenciar
action-unsilence = Dejar de silenciar
action-silence-1h = Durante 1 hora
action-silence-1d = Durante 1 día
action-silence-end = Hasta que termine
action-error-ended = Ya había terminado.
action-error-failed = No se pudo completar. Inténtalo de nuevo.

## Dashboard
dashboard-open-now = Abiertas ahora
dashboard-last-period = { $days ->
    [one] Últimas 24 horas
   *[other] Últimos { $days } días
}
dashboard-truncated = Demasiadas para dibujar: faltan las más antiguas.
dashboard-see-more = Ver { $count } más
dashboard-see-rest = Ver el resto
dashboard-headline-quiet = Todo en calma
dashboard-headline-none-need = { $count ->
    [one] { $count } alerta abierta, ninguna te necesita
   *[other] { $count } alertas abiertas, ninguna te necesita
}
dashboard-headline-need = { $count ->
    [one] { $count } alerta necesita atención
   *[other] { $count } alertas necesitan atención
}
dashboard-headline-need-over = { $count ->
    [one] Al menos { $count } alerta necesita atención
   *[other] Al menos { $count } alertas necesitan atención
}
dashboard-headline-with-critical = { $headline }, { $critical } crítica{ $critical ->
    [one] { "" }
   *[other] s
}
dashboard-story-ended = La última alerta terminó { $ago }.
dashboard-story-quiet = { $days ->
    [one] No pasó nada en las últimas 24 horas.
   *[other] No pasó nada en los últimos { $days } días.
}
dashboard-story-summary = { $days ->
    [one] En las últimas 24 horas: { $parts }.
   *[other] En los últimos { $days } días: { $parts }.
}

## Timeline
timeline-no-alerts = Sin alertas.
timeline-what-went-wrong = Qué falló
timeline-nothing-went-wrong = No falló nada.
timeline-show-fewer = Ver menos
timeline-show-more = Ver { $count } más
timeline-not-shown = { $count ->
    [one] { $count } no se muestra
   *[other] { $count } no se muestran
}
timeline-notices = Avisos
timeline-none-of = Sin { $items }.
timeline-still-open = Sigue abierta
timeline-run-several = { $count } desde el { $start }
timeline-severity-for = { $severity } durante { $duration }
timeline-quiet = Nadie avisó de que terminó

## Alerts list
alerts-empty-open = No hay nada abierto.
alerts-empty-resolved = Aún no se ha resuelto nada.
alerts-empty-notice = No hay avisos.
alerts-empty-open-filtered = No hay nada abierto con estos filtros.
alerts-empty-resolved-filtered = Aún no se ha resuelto nada con estos filtros.
alerts-empty-notice-filtered = No hay avisos con estos filtros.
alerts-filter-nature = Todas las categorías
alerts-filter-severity = Todas las severidades
alerts-filter-source = Todos los orígenes
alerts-filter-handled = Atendidas o no
alerts-filter-unhandled = Nadie está en ello
alerts-filter-acknowledged = Alguien está en ello
alerts-filter-silenced = Silenciadas o no
alerts-filter-not-silenced = Sin silenciar
alerts-filter-muted = Silenciadas
alerts-filter-remove = Quitar filtro: { $label }
alerts-filter-remove-title = Quitar este filtro
alerts-latest-of = Últimas { $shown } de { $total }
alerts-show-more = Ver más
alerts-own-page-prefix = Lo que envía { $source } está en
alerts-own-page-link = su propia página

## Alert table & list
alert-col-alert = Alerta
alert-col-category = Categoría
alert-col-source = Origen
alert-col-reports = Reportes
alert-col-when = Cuándo
alert-sort-severity = Ordenar por severidad
alert-other-list = Otras alertas
alert-shortcuts-and = y
alert-shortcuts-after = pasan a la siguiente y a la anterior

## Alert detail
alert-missing-title = Esta alerta no existe
alert-missing-body = Las alertas que terminaron hace más de { $days } días se borran.
alert-all-attacks = Todos sus ataques
alert-what-happened = Qué pasó
alert-details = Detalles
alert-field-category = Categoría
alert-field-source = Origen
alert-field-service = Servicio
alert-field-first-seen = Primera vez
alert-field-last-seen = Última vez
alert-field-came-back = Reincidencia
alert-field-came-back-value = { $count } veces seguidas desde el { $at }
alert-field-reports = Reportes
alert-history-truncated = Empezó antes de que Alertfold guardara historial, así que falta el inicio.
alert-after-began = { $duration } después de empezar
alert-until = hasta el { $at }
alert-after-began-and-until = { $duration } después de empezar, y hasta el { $at }
change-opened = Reportada como { $severity }
change-repeated = { $count ->
    [one] Reportada de nuevo
   *[other] Reportada { $count } veces más
}
change-severity = Cambió a { $severity }
change-acknowledged = { $who } está en ello
change-released = { $who } ya no está en ello
change-silenced = { $who } la silenció
change-unsilenced = { $who } terminó el silencio
change-silence-ended = Terminó el silencio
change-resolved = Resuelta
change-quiet = Cerrada: su origen dejó de reportarla

## Related alerts
related-nearby = En el mismo servidor, más o menos a la vez
related-nearby-note = Puede que no tengan nada que ver con esta.
related-same = Sobre lo mismo
related-about-open = { $source }, abierta: { $shared }
related-about-resolved = { $source }, resuelta: { $shared }
related-about-notice = { $source }, aviso: { $shared }
related-more = Y { $count } más
# At the end of a list of names.
related-shared-more = { $count } más

## Trends
trends-headline = { $count ->
    [one] { $count } alerta en { $days } días
   *[other] { $count } alertas en { $days } días
}
trends-truncated = Hay demasiadas para contarlas y faltan las más antiguas.
trends-retention = Las alertas que terminaron hace más de { $days } días se borran, así que no aparecen aquí.
trends-without-module-before = Sin { $source }, que tiene
trends-without-module-link = su propia página
trends-per-day = Nuevas alertas por día
trends-no-new = Sin alertas nuevas
trends-time-to-resolve = Tiempo de resolución
trends-col-category = Categoría
trends-col-alerts = Alertas
trends-col-resolved = Resueltas
trends-col-median = Mediana
trends-col-longest = Mayor
trends-loudest = Lo que más alerta
trends-from-source = de { $source }
trends-reported-times = { $count ->
    [one] Reportada { $count } vez
   *[other] Reportada { $count } veces
}

## Setup / Config
config-tab-destinations = Destinos
config-tab-sources = Orígenes
config-tab-playground = Playground
config-destinations-empty = Añade un destino en la configuración para recibir avisos de las alertas.
config-up-to-date = Al día
config-waiting = { $count } pendiente{ $count ->
    [one] { "" }
   *[other] s
} de envío
config-link-prefix = Vincular
config-link-private = un chat privado
config-link-or = o
config-link-group = un grupo
config-sources-empty = Añade un origen en la configuración para recibir alertas.
config-col-source = Origen
config-col-kind = Tipo
config-col-last-sent = Último envío
config-col-open = Abiertas
config-col-kept = Alertas guardadas
config-source-removed = Ya no está en la configuración
config-nothing-yet = Nada todavía
source-kind-events = Formato propio de Alertfold
source-kind-jobs = Tareas que reportan

## Playground
playground-empty = Añade un destino en la configuración para probar sus mensajes.
playground-destination = Destino
playground-alert = Alerta
playground-example = Un ejemplo
playground-real = Alertas reales
playground-kind = Tipo
playground-severity = Severidad
playground-status = Estado
playground-status-open = Abierta
playground-status-resolved = Resuelta
playground-status-notice = Aviso
playground-message = Mensaje
playground-no-templates = Solo Telegram tiene plantillas: los mensajes de este destino son siempre así.
playground-send = Enviar una prueba
playground-sending = Enviando…
playground-sent = Enviado
playground-not-sent = No se ha enviado: { $error }

## Playground: the template
playground-template = Plantilla
playground-tab-visual = Visual
playground-tab-code = Código
playground-tab-configuration = Configuración
playground-only-code = Esta plantilla solo se puede escribir como código.
playground-reset = Volver a la que está en uso
playground-format = Formato
playground-bold = Negrita
playground-italic = Cursiva
playground-underline = Subrayado
playground-strikethrough = Tachado
playground-code = Ancho fijo
playground-code-short = Código
playground-quote = Cita
playground-spoiler = Spoiler, oculto hasta que se toca
playground-spoiler-short = Spoiler
playground-link = Enlace
playground-link-address = Dirección del enlace
playground-link-placeholder = https://example.com o { $variable }
playground-link-add = Añadir enlace
playground-when = Solo si…
playground-when-about = Mostrar la selección, o su línea, solo si hay un valor
playground-when-summary = hay un resumen
playground-when-service = hay un servicio
playground-when-links = hay enlaces
playground-when-resolved = se ha resuelto
playground-when-continuation = terminó y ha vuelto
playground-when-quiet = se cerró sin noticias
playground-when-acknowledged = alguien está en ello
playground-when-silenced = está silenciada
playground-when-recurrence = vuelve una y otra vez
playground-when-reminder = es un recordatorio
playground-when-repeated = se ha reportado más de una vez
playground-when-critical = es crítica
playground-keep-before = Aquí no se guarda nada. Para conservarla, copia esto en
playground-keep-of = de
playground-keep-after = y reinicia Alertfold.
playground-keep-only = Solo para este tipo de alerta
playground-keep-text = Para la configuración
playground-copy = Copiar
playground-copied = Copiado
playground-selected = Seleccionado

## Playground: the values
playground-values = Valores
playground-values-about = Cámbialos para probar otras alertas: la real se queda como está. Elige un nombre para añadirlo a la plantilla.
playground-values-reset = Volver a los de la alerta
playground-values-add = Añadirlo a la plantilla
playground-values-more = Origen, fechas y personas
playground-values-made = Se obtienen de los demás
playground-values-empty = vacío ahora
playground-labels = labels, una en cada línea: nombre = valor
playground-links = links, uno en cada línea: título y dirección
playground-about = about, uno en cada línea: tipo y valor
playground-links-example = Gráfica https://example.com
playground-silenced-by = silenciada por
playground-silenced-until = silenciada hasta
playground-nobody = Nadie
playground-by-nobody = Por nadie
playground-until-it-ends = Hasta que termine

## Software
software-title = Software
software-empty-config = Aquí está lo que necesitan tus imágenes y repositorios. Añade una fuente de uno de estos tipos:
software-headline =
    { $count ->
        [0] Ningún software necesita nada
        [one] { $count } imagen o repositorio necesita algo
       *[other] { $count } imágenes y repositorios necesitan algo
    }
software-headline-none-need =
    { $count ->
        [one] { $count } imagen o repositorio tiene algo por hacer, y no te necesita
       *[other] { $count } imágenes y repositorios tienen algo por hacer, y ninguno te necesita
    }
software-note = Lo que está abierto y las actualizaciones de los últimos { $days } días que nadie ha dicho que se hicieran.
software-to-do = Por hacer
software-unfixed = Todavía sin arreglo
software-updated = Últimas actualizaciones hechas
software-runs-on = Funciona en { $servers }
software-made-from = Repositorio:
software-makes = Imágenes:
software-more = { $count } más
software-less = Mostrar menos
software-silenced = Silenciada
software-flaws = Vulnerabilidades en varios sitios
software-flaws-note = Abiertas en más de una imagen o repositorio.
software-flaws-cut = Algunas imágenes tienen más vulnerabilidades de las que caben en una alerta, así que puede haber otras.
software-flaw-fix = Hay un arreglo
software-flaw-no-fix = Todavía sin arreglo

## CrowdSec
crowdsec-tab-overview = Resumen
crowdsec-tab-attacks = Ataques
crowdsec-tab-addresses = Direcciones
crowdsec-tab-health = Estado
crowdsec-filter-outcome = Resultado
crowdsec-filter-rule = Regla
crowdsec-filter-target = Objetivo
crowdsec-filter-country = País
crowdsec-filter-network = Red
crowdsec-filter-address = Dirección
crowdsec-outcome-blocked = Bloqueado
crowdsec-outcome-blocked-about = CrowdSec indicó a los servidores que lo bloquearan
crowdsec-outcome-simulated = Simulado
crowdsec-outcome-simulated-about = Se habría bloqueado, pero su regla está en simulación
crowdsec-outcome-allowed = Sin bloquear
crowdsec-outcome-allowed-about = CrowdSec solo lo detectó
crowdsec-remove-filter = Quitar este filtro
crowdsec-empty-config-before = Añade un origen con
crowdsec-empty-config-after = en la configuración para ver sus ataques aquí.
crowdsec-no-attacks-period = { $days ->
    [one] Sin ataques en las últimas 24 horas.
   *[other] Sin ataques en los últimos { $days } días.
}
crowdsec-no-attacks-filtered = { $days ->
    [one] Sin ataques en las últimas 24 horas con estos filtros.
   *[other] Sin ataques en los últimos { $days } días con estos filtros.
}
crowdsec-headline-none = Sin ataques
crowdsec-headline-summary = { $attacks } desde { $addresses }
crowdsec-attack-count = { $count ->
    [one] { $count } ataque
   *[other] { $count } ataques
}
crowdsec-address-count = { $count ->
    [one] { $count } dirección
   *[other] { $count } direcciones
}
crowdsec-blocked-now = { $count ->
    [0] Ninguna dirección bloqueada ahora
    [one] { $count } dirección bloqueada ahora
   *[other] { $count } direcciones bloqueadas ahora
}
crowdsec-simulated-note = { $count ->
    [one] { $count } ataque activó una regla que solo está en simulación.
   *[other] { $count } ataques activaron una regla que solo está en simulación.
}
crowdsec-over-time = Ataques a lo largo del tiempo
crowdsec-where-from = De dónde vienen
crowdsec-not-known = Sin datos.
crowdsec-how = Cómo
crowdsec-targets = A qué apuntan
crowdsec-networks = Redes
crowdsec-top-attackers = Quién ataca más
crowdsec-all-addresses = Todas las direcciones
crowdsec-latest-attacks = Últimos ataques
crowdsec-all-attacks = Todos los ataques
crowdsec-see-what-to-do = Ver qué hacer
crowdsec-unhealthy-more = { $title }, y { $count } más.
crowdsec-listed-latest = Últimos { $shown } de { $total }. Filtra para ver otros.
crowdsec-listed-active = Las { $shown } más activas de { $total }. Filtra para ver otras.
crowdsec-listed-all = { $total } en total
crowdsec-which-ones = Cuáles
crowdsec-blocked-tab = Bloqueadas ahora ({ $count })
crowdsec-attacked-in = { $days ->
    [one] Atacaron en 24 horas
   *[other] Atacaron en { $days } días
}
crowdsec-none-blocked = Ninguna dirección bloqueada ahora.
crowdsec-show-all = Ver todo ({ $count })
crowdsec-stop-filtering = Dejar de filtrar por esto
crowdsec-only-filter = Solo { $name }
crowdsec-col-address = Dirección
crowdsec-col-from = Desde
crowdsec-col-rules = Reglas
crowdsec-col-targets = Objetivos
crowdsec-col-attacks = Ataques
crowdsec-col-last = Último
crowdsec-col-blocked-for = Bloqueada durante
crowdsec-col-rule = Regla
crowdsec-col-target = Objetivo
crowdsec-col-result = Resultado
crowdsec-col-events = Eventos
crowdsec-its-attacks = Sus ataques
crowdsec-not-now = Ahora no
crowdsec-more-sr = más
crowdsec-addresses-attacked = Direcciones que atacaron
crowdsec-now = Ahora
crowdsec-blocked-until = Bloqueada hasta el { $at }
crowdsec-not-blocked = Sin bloquear
crowdsec-last-attack = Último ataque
crowdsec-lookup = Consultar en CrowdSec
crowdsec-see-attacks = Ver los ataques
crowdsec-band-summary = { $days ->
    [one] { $attacks } en 24 horas
   *[other] { $attacks } en { $days } días
}
crowdsec-band-not-blocked = { $count } sin bloquear

## CrowdSec findings
findings-title = Merece un vistazo
findings-neighbors-title = { $addresses } vecinos en { $range } atacan a la vez
findings-neighbors-what = { $attacks } desde { $network }. Bloquear el rango también detendría al resto.
findings-neighbors-what-plain = { $attacks }. Bloquear el rango también detendría al resto.
findings-returned-title = { $count ->
    [one] { $count } dirección volvió cuando terminó el bloqueo
   *[other] { $count } direcciones volvieron cuando terminó el bloqueo
}
findings-returned-what = { $count ->
    [one] { $addresses }. Un bloqueo más largo la habría mantenido fuera.
   *[other] { $addresses }. Un bloqueo más largo las habría mantenido fuera.
}
findings-only-simulated-title = { $rule } solo está en simulación
findings-only-simulated-what = { $count ->
    [one] Detectó { $addresses } que nada más bloqueó. Si es atacante, puede empezar a bloquear.
   *[other] Detectó { $addresses } que nada más bloqueó. Si todas son atacantes, puede empezar a bloquear.
}
findings-copied = Copiado
findings-copy-command = Copiar el comando para bloquearlo

## World map
map-attack-tooltip = { $count ->
    [one] { $count } ataque
   *[other] { $count } ataques
}
map-your-servers = Tus servidores
map-server-silent = no pide la lista de bloqueos
map-pin-servers-count = { $count ->
    [one] { $count } servidor
   *[other] { $count } servidores
}

## CrowdSec health
health-setup = Para saber si CrowdSec lee los registros y si los servidores bloquean lo que decide, indica dónde están sus métricas en su origen:
health-never-asked = Alertfold aún no le ha preguntado. Lo hace cada minuto.
health-working = CrowdSec funciona bien
health-broken = { $count ->
    [one] { $count } problema detectado
   *[other] { $count } problemas detectados
}
health-version = Versión { $version }
health-running-for = en marcha desde hace { $duration }
health-checked = Comprobado { $ago }.
health-stale = Esto es lo que respondió la última vez.
health-path-label = De los registros a los bloqueos
health-path-logs = Líneas leídas
health-path-understood = { $percent } comprendidas
health-path-possible = Posibles ataques
health-path-watching = en observación ahora
health-path-alerts = Alertas
health-path-keeps = que guarda CrowdSec
health-path-blocks = Bloqueos
health-path-own-rules = { $count } de sus propias reglas
health-path-servers = Servidores que bloquean
health-path-servers-of = { $blocking } de { $total }
health-path-nobody = nadie pide los bloqueos
health-path-waiting = esperando a que consulten
health-path-asked-10m = consultaron en los últimos 10 minutos
health-lines-title = Líneas de registro en 24 horas
health-lines-understood = Comprendidas
health-lines-other = No comprendidas
health-lines-none = Sin líneas
health-servers-title = Quién bloquea
health-servers-none = Ningún servidor pide la lista de bloqueos.
health-servers-asked = Consultó { $ago }
health-servers-silent = No consulta
health-servers-waiting = Esperando consulta
health-rules-title = Reglas
health-rules-none = Ninguna regla ha detectado nada todavía.
health-rules-col-rule = Regla
health-rules-col-watching = Observando
health-rules-col-alerts = Alertas
health-rules-col-told = En Alertfold
health-logs-title = Qué lee
health-logs-none = No ha leído ningún registro.
health-logs-understood = { $percent } de { $read } comprendidas
health-logs-ignored = { $count ->
    [one] { $count } línea era de direcciones permitidas.
   *[other] { $count } líneas eran de direcciones permitidas.
}
health-blocks-title = Por qué bloquea
health-blocks-none = Nada bloqueado ahora.

## CrowdSec health advice
advice-unreachable-title = CrowdSec no responde
advice-unreachable-what = Puede estar detenido o sus métricas en otra dirección: { $error }.
advice-not-reading-title = No ha leído registros desde el { $since }
advice-not-reading-what = No puede detectar ningún ataque. Comprueba que el origen de los registros exista.
advice-no-servers-title = Nada bloquea lo que decide
advice-no-servers-what = Ningún servidor le pide las direcciones a bloquear. Instala un bouncer en cada uno que deba hacerlo.
advice-silent-server-title = { $name } no ha pedido la lista de bloqueos desde el { $since }
advice-silent-server-what = Nuevos atacantes pueden llegar a él. Revisa su bouncer.
advice-not-understood-title = No comprende ninguno de los registros de { $logs }
advice-not-understood-what = No puede detectar ataques allí. Puede que no esté instalada la colección que los lee.
advice-untold-title = { $count ->
    [one] { $count } alerta solo está en CrowdSec
   *[other] { $count } alertas solo están en CrowdSec
}
advice-untold-what = Nunca informó a Alertfold sobre { $rules }. Puede que sean de antes de conectarlo o de reglas que no bloquean. Para verlas aquí, añade la notificación a un perfil que las incluya.

## CrowdSec block origins
origin-crowdsec = Reglas propias
origin-capi = Lista comunitaria
origin-cscli = Añadido a mano
origin-lists = Otras listas de bloqueo
origin-console = Consola de CrowdSec
