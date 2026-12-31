# Cadenas de la aplicación web en React.

## Navigation & Shell
nav-areas = Áreas
nav-now = Ahora
nav-alerts = Alertas
nav-trends = Tendencias
nav-setup = Ajustes
nav-open-notice = { $count ->
    [one] { $count } abierta
   *[other] { $count } abiertas
}. Gravedad más alta: { $severity }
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
alerts-filter-server = Servidor
alerts-filter-software = Software
alerts-filter-app = Web/app
bulk-visible = Seleccionar todas las alertas visibles
bulk-one = Seleccionar { $title }
bulk-all = Seleccionar todos los resultados
bulk-hidden = Fuera de la tabla · { $count }
bulk-too-many = Demasiadas alertas. Acota los filtros y vuelve a seleccionar.
bulk-count = Seleccionadas · { $count }
bulk-clear = Quitar selección
bulk-done = Alertas actualizadas · { $count } de { $total }
alerts-show-more = Ver más
alerts-own-page-prefix = Las alertas de { $source } están en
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
alert-field-copies = Copias
alert-copy-failing = { $copy }: sigue reportándola, la última vez el { $at }
alert-copy-nameless = Sin nombre
alert-copy-over = { $copy }: resuelta desde el { $at }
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
trends-without-module-before = Sin las alertas de { $source }, que están en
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
playground-titled = La primera línea es el título.
playground-json = Genera JSON: cada valor se escribe con sus comillas.
playground-subject = Asunto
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

## Attacks
attacks-title = Ataques
attacks-filter-tool = Origen
attacks-source = Origen
attacks-for-good = Para siempre
attacks-blocked-for-good = Bloqueada para siempre
attacks-only-on = solo en { $servers }
attacks-only-on-about = fail2ban solo bloquea en su propio servidor: { $servers }
attacks-only-somewhere = solo en un servidor
attacks-only-somewhere-about = fail2ban solo bloquea en su propio servidor, y no dijo cuál es
attacks-block-unknown = Bloqueada, pero no se sabe por cuánto tiempo
attacks-blocks-known-since = Solo se conocen los bloqueos comunicados desde el { $at }: las alertas anteriores se borraron o Alertfold aún no estaba.
attacks-tab-overview = Resumen
attacks-tab-attacks = Ataques
attacks-tab-addresses = Direcciones
attacks-tab-health = Estado
attacks-filter-outcome = Resultado
attacks-filter-rule = Regla
attacks-filter-target = Objetivo
attacks-filter-country = País
attacks-filter-network = Red
attacks-filter-address = Dirección
attacks-outcome-blocked = Bloqueado
attacks-outcome-blocked-about = CrowdSec o fail2ban lo bloqueó
attacks-outcome-simulated = Simulado
attacks-outcome-simulated-about = Se habría bloqueado, pero su regla está en simulación
attacks-outcome-allowed = Sin bloquear
attacks-outcome-allowed-about = Solo se detectó
attacks-remove-filter = Quitar este filtro
attacks-empty-config-before = Añade un origen de uno de estos tipos:
attacks-empty-config-after = para ver aquí sus ataques.
attacks-no-attacks-period = { $days ->
    [one] Sin ataques en las últimas 24 horas.
   *[other] Sin ataques en los últimos { $days } días.
}
attacks-no-attacks-filtered = { $days ->
    [one] Sin ataques en las últimas 24 horas con estos filtros.
   *[other] Sin ataques en los últimos { $days } días con estos filtros.
}
attacks-headline-none = Sin ataques
attacks-headline-summary = { $attacks } desde { $addresses }
attacks-attack-count = { $count ->
    [one] { $count } ataque
   *[other] { $count } ataques
}
attacks-address-count = { $count ->
    [one] { $count } dirección
   *[other] { $count } direcciones
}
attacks-blocked-now = { $count ->
    [0] Ninguna dirección bloqueada ahora
    [one] { $count } dirección bloqueada ahora
   *[other] { $count } direcciones bloqueadas ahora
}
attacks-simulated-note = { $count ->
    [one] { $count } ataque activó una regla que solo está en simulación.
   *[other] { $count } ataques activaron una regla que solo está en simulación.
}
attacks-over-time = Ataques a lo largo del tiempo
attacks-where-from = De dónde vienen
attacks-not-known = Sin datos.
attacks-how = Cómo
attacks-targets = A qué apuntan
attacks-networks = Redes
attacks-top-attackers = Quién ataca más
attacks-all-addresses = Todas las direcciones
attacks-latest-attacks = Últimos ataques
attacks-all-attacks = Todos los ataques
attacks-see-what-to-do = Ver qué hacer
attacks-unhealthy-more = { $title }, y { $count } más.
attacks-listed-latest = Últimos { $shown } de { $total }. Filtra para ver otros.
attacks-listed-active = Las { $shown } más activas de { $total }. Filtra para ver otras.
attacks-listed-all = { $total } en total
attacks-which-ones = Cuáles
attacks-blocked-tab = Bloqueadas ahora ({ $count })
attacks-attacked-in = { $days ->
    [one] Atacaron en 24 horas
   *[other] Atacaron en { $days } días
}
attacks-none-blocked = Ninguna dirección bloqueada ahora.
attacks-show-all = Ver todo ({ $count })
attacks-stop-filtering = Dejar de filtrar por esto
attacks-only-filter = Solo { $name }
attacks-col-address = Dirección
attacks-col-from = Desde
attacks-col-rules = Reglas
attacks-col-targets = Objetivos
attacks-col-attacks = Ataques
attacks-col-last = Último
attacks-col-blocked-for = Bloqueada durante
attacks-col-rule = Regla
attacks-col-target = Objetivo
attacks-col-result = Resultado
attacks-col-events = Eventos
attacks-its-attacks = Sus ataques
attacks-not-now = Ahora no
attacks-more-sr = más
attacks-addresses-attacked = Direcciones que atacaron
attacks-now = Ahora
attacks-blocked-until = Bloqueada hasta el { $at }
attacks-not-blocked = Sin bloquear
attacks-last-attack = Último ataque
attacks-lookup = Consultar en CrowdSec
attacks-see-attacks = Ver los ataques
attacks-band-summary = { $days ->
    [one] { $attacks } en 24 horas
   *[other] { $attacks } en { $days } días
}
attacks-band-not-blocked = { $count } sin bloquear

## Attacks findings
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
    [one] Detectó { $addresses } que ninguna otra regla de CrowdSec bloqueó. Si es atacante, puede empezar a bloquear.
   *[other] Detectó { $addresses } que ninguna otra regla de CrowdSec bloqueó. Si todas son atacantes, puede empezar a bloquear.
}
findings-both-title = { $count ->
    [one] CrowdSec y fail2ban detectaron { $count } dirección
   *[other] CrowdSec y fail2ban detectaron { $count } direcciones
}
findings-both-what = { $addresses }. Cada herramienta las vio por su cuenta, así que es difícil que sea un error.
findings-several-servers-title = { $count ->
    [one] { $count } dirección fue bloqueada en un servidor tras otro
   *[other] { $count } direcciones fueron bloqueadas en un servidor tras otro
}
findings-several-servers-what = { $addresses }. fail2ban solo bloquea en su propio servidor, así que los demás seguían abiertos.
findings-copied = Copiado
findings-copy-command = Copiar el comando para bloquearlo

## World map
map-attack-tooltip = { $count ->
    [one] { $count } ataque
   *[other] { $count } ataques
}
map-lights = { $hours ->
    [one] Las luces son los ataques de la última hora: cuanto más grandes y brillantes, más hay. La del anillo es el último.
   *[other] Las luces son los ataques de las últimas { $hours } horas: cuanto más grandes y brillantes, más hay. La del anillo es el último.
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

## Websites
websites-title = Webs
websites-all = Todas las webs
websites-see-all = Ver las webs
websites-empty-config = Ninguna fuente dice cómo están tus webs. Deja que Alertfold lea tu Gatus:
websites-empty-hidden = Si ya lo hace, la página está oculta con
websites-headline-none = Aún no hay webs
websites-not-asked = No se han podido pedir las webs. Se vuelve a intentar solo.
websites-outdated = No se han podido volver a pedir las webs.
websites-headline-up = Todas las webs funcionan
websites-headline-some = { $count ->
    [one] { $count } web funciona, y del resto no se sabe nada
   *[other] { $count } webs funcionan, y del resto no se sabe nada
}
websites-headline-unknown = Ahora no se sabe nada de las webs
websites-headline-down = { $count ->
    [one] { $count } web caída
   *[other] { $count } webs caídas
}
websites-headline-partial = { $count ->
    [one] { $count } web falla desde algunos sitios
   *[other] { $count } webs fallan desde algunos sitios
}
websites-wrong = Con problemas
websites-no-group = Otras
websites-none-so = Ahora no hay ninguna así.
websites-only-all = Todas
websites-only-down = Caídas
websites-only-partial = Solo desde algunos sitios
websites-only-certificate = El certificado caduca pronto
websites-not-read = { $place }: no se ha podido leer desde hace { $duration }.
websites-uptime = Disponible
websites-uptime-of = Disponible el { $uptime }
websites-response = Tiempo de respuesta
websites-certificate = Certificado
websites-certificate-over = Caducado
websites-certificates-soon = { $count ->
    [one] { $count } certificado caduca pronto
   *[other] { $count } certificados caducan pronto
}
websites-days = { $count ->
    [one] { $count } día
   *[other] { $count } días
}
websites-state-up = Funciona
websites-state-down = Caída
websites-state-down-for = Caída desde hace { $duration }
websites-state-partial = Falla desde { $places }
websites-state-unknown = Sin comprobar últimamente
websites-untold-short = sin alerta
websites-untold = No ha llegado ninguna alerta de esto. Comprueba que su fuente las envía aquí.
websites-no-checks = Sin comprobaciones
websites-part-down = Caída durante { $duration }
websites-part-down-some = { $count ->
    [one] { $count } web estuvo caída
   *[other] { $count } webs estuvieron caídas
}
websites-part-failed = Fallaron { $failed } de { $count } comprobaciones
websites-part-well = Todas las comprobaciones fueron bien
websites-part-took = { $time } de media
websites-bars = Algo falló en { $failed } de { $count } partes del tiempo
websites-bars-last = La última vez fue { $when }: { $what }
websites-line = Tiempo de respuesta desde { $place }
websites-view-down = No llega a ella
websites-view-last = Última comprobación { $ago }
websites-reached = Fueron bien el { $share } de { $count } comprobaciones
websites-open = Abrir
websites-alerts = Alertas
websites-no-alerts = Ninguna en este tiempo.
websites-lasted = Duró { $duration }
websites-still-open = Sigue abierta
websites-failures = Últimas comprobaciones fallidas
websites-no-failures = Ninguna en los últimos dos días.
websites-conditions = Qué se comprueba
websites-condition-met = Se cumple
websites-condition-failed = No se cumple
websites-gone = Ninguna fuente comprueba ahora esta web.
websites-band-uptime = { $days ->
    [one] Disponibles el { $uptime } de 24 horas
   *[other] Disponibles el { $uptime } de { $days } días
}
