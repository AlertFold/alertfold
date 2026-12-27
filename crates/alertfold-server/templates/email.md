{{ state }}

**{{ incident.title }}**
{% if !incident.summary.is_empty() %}
{{ incident.summary }}
{% endif %}
{% if let Some(service) = incident.service %}- Service: {{ service }}
{% endif %}- Source: {{ incident.source }}
- Since: {{ since }}
{% for link in incident.links %}- [{{ link.title }}]({{ link.url }})
{% endfor %}
