//! What each channel says without a template of its own, and what the playground
//! starts with.

/// What there is to say about how it goes.
macro_rules! news {
    () => {
        r#"
{%- if continuation %}
{{ continuation }}
{%- endif %}
{%- if duration %}
Resolved after {{ duration }}
{%- endif %}
{%- if quiet %}
Closed: no news of it for {{ quiet }}
{%- endif %}
{%- if recurrence %}
🔁 {{ recurrence }}
{%- endif %}
{%- if still_open %}
⏰ {{ still_open }}
{%- endif %}
{%- if summary %}
{{ summary }}
{%- endif %}"#
    };
}

/// Telegram adds this itself, next to its buttons.
macro_rules! people {
    () => {
        r#"
{%- if status == 'open' and acknowledged_by %}
✋ {{ acknowledged_by }} is on it
{%- endif %}
{%- if status == 'open' and silenced %}
🔕 Silenced by {{ silenced.by }} until {% if silenced.until %}{{ silenced.until|time }}{% else %}it ends{% endif %}
{%- endif %}"#
    };
}

macro_rules! origin {
    () => {
        "{% if service %}{{ service }} · {% endif %}{{ source }}"
    };
}

macro_rules! links {
    () => {
        r#"
{%- if links %}
{% for link in links %}{% if not loop.first %} · {% endif %}<a href="{{ link.url }}">{{ link.title }}</a>{% endfor %}
{%- endif %}"#
    };
}

/// The alerts of a group, one in each line.
macro_rules! alerts {
    ($title:literal) => {
        concat!(
            "
{%- for alert in alerts %}
{{ alert.icon }} ",
            $title,
            r#"
{%- if alert.service %} · {{ alert.service }}{% endif %}
{%- if alert.recurrence %} 🔁 {{ alert.recurrence }}{% endif %}
{%- if alert.still_open %} ⏰ {{ alert.still_open }}{% endif %}
{%- if alert.status == 'open' and alert.acknowledged_by %} ✋ {{ alert.acknowledged_by }}{% endif %}
{%- if alert.status == 'open' and alert.silenced %} 🔕{% endif %}
{%- endfor %}
{%- if more %}
and {{ more }} more
{%- endif %}"#
        )
    };
}

pub const TELEGRAM: &str = concat!(
    "{{ icon }} <b>{{ title }}</b>",
    news!(),
    "\n<i>",
    origin!(),
    "</i>",
    links!()
);

pub const SLACK: &str = concat!(
    "{{ icon }} <b>{{ title }}</b>",
    news!(),
    "\n",
    origin!(),
    people!(),
    links!()
);

/// The first line is what a notification shows.
pub const DISCORD: &str = concat!(
    "{{ icon }} <b>{{ title }}</b>",
    news!(),
    people!(),
    links!(),
    "\n<footer>",
    origin!(),
    "</footer>"
);

/// Its links are buttons.
pub const NTFY: &str = concat!(
    "{{ icon }} {{ title }}",
    news!(),
    "\n",
    origin!(),
    people!()
);

/// Only a notification can be touched, so the links are in the text too.
pub const GOTIFY: &str = concat!(
    "{{ icon }} {{ title }}",
    news!(),
    "\n",
    origin!(),
    people!(),
    "
{%- for link in links %}
{{ link.title }}: {{ link.url }}
{%- endfor %}"
);

/// For Telegram, Slack and Discord.
pub const LINKED_GROUP: &str = concat!(
    "{{ icon }} <b>{{ title }}: {{ state }}</b>",
    alerts!(
        r#"{% if alert.url %}<a href="{{ alert.url }}">{{ alert.title }}</a>{% else %}{{ alert.title }}{% endif %}"#
    )
);

pub const NTFY_GROUP: &str = concat!(
    "{{ icon }} {{ title }}: {{ state }}",
    alerts!("{{ alert.title }}")
);

pub const GOTIFY_GROUP: &str = concat!(
    "{{ icon }} {{ title }}: {{ state }}",
    alerts!("{{ alert.title }}"),
    "
{%- if page %}
Alertfold: {{ page }}
{%- endif %}"
);

/// It does not say how bad it is or if it is over: some programs start another
/// conversation when it changes.
pub const SUBJECT: &str = "[{{ nature }}] {{ title }}";

pub const EMAIL: &str = r#"<div style="max-width:560px;margin:0 auto;padding:4px 0 4px 16px;border-left:4px solid {{ color }}">
<p style="margin:0;font-weight:600;color:{{ color }}">{{ state }}</p>
<h1 style="margin:4px 0 12px;font-size:20px;line-height:1.3">{{ title }}</h1>
{% if summary %}<p style="margin:0 0 12px;white-space:pre-wrap;overflow-wrap:anywhere">{{ summary }}</p>
{% endif %}<p style="margin:0;font-size:14px;opacity:.75">{% if service %}{{ service }} · {% endif %}{{ source }} · since {{ first_seen|time('%Y-%m-%d %H:%M UTC') }}</p>
{% if links %}<p style="margin:12px 0 0">{% for link in links %}{% if not loop.first %} · {% endif %}<a href="{{ link.url }}" style="color:#0969da">{{ link.title }}</a>{% endfor %}</p>
{% endif %}</div>"#;

/// For programs that show no HTML.
pub const EMAIL_TEXT: &str = "{{ state }}

**{{ title }}**
{% if summary %}
{{ summary }}
{% endif %}
{% if service %}- Service: {{ service }}
{% endif %}- Source: {{ source }}
- Since: {{ first_seen|time('%Y-%m-%d %H:%M UTC') }}
{% for link in links %}- [{{ link.title }}]({{ link.url }})
{% endfor %}";

pub const EMAIL_GROUP: &str = r#"<div style="max-width:560px;margin:0 auto;padding:4px 0 4px 16px;border-left:4px solid {{ color }}">
<h1 style="margin:0 0 12px;font-size:20px;line-height:1.3">{{ title }}: {{ state }}</h1>
{% for alert in alerts %}<p style="margin:0 0 12px;overflow-wrap:anywhere"><strong>{% if alert.url %}<a href="{{ alert.url }}" style="color:#0969da">{{ alert.title }}</a>{% else %}{{ alert.title }}{% endif %}</strong><br>
<span style="font-size:14px;opacity:.75">{{ alert.state }} · {% if alert.service %}{{ alert.service }} · {% endif %}{{ alert.source }}</span></p>
{% endfor %}{% if more %}<p style="margin:0">and {{ more }} more</p>
{% endif %}</div>"#;

pub const EMAIL_GROUP_TEXT: &str = "**{{ title }}: {{ state }}**

{% for alert in alerts %}- {{ alert.state }}: {% if alert.url %}[{{ alert.title }}]({{ alert.url }}){% else %}{{ alert.title }}{% endif %}{% if alert.service %} · {{ alert.service }}{% endif %} · {{ alert.source }}
{% endfor %}{% if more %}- and {{ more }} more
{% endif %}";

pub const WEBHOOK: &str = r#"{
  "id": {{ id }},
  "source": {{ source }},
  "status": {{ status }},
  "nature": {{ nature }},
  "severity": {{ severity }},
  "title": {{ title }},
  "summary": {{ summary }},
  "service": {{ service }},
  "labels": {{ labels }},
  "links": {{ links }},
  "about": {{ about }},
  "count": {{ count }},
  "episode": {{ episode }},
  "recurring_since": {{ recurring_since }},
  "first_seen": {{ first_seen }},
  "last_seen": {{ last_seen }},
  "resolved_at": {{ resolved_at }},
  "returned_as": {{ returned_as }},
  "acknowledged_by": {{ acknowledged_by }},
  "silenced": {{ silenced }}
}"#;
