**{{ title }}**

{% for (incident, state, url) in incidents %}- {{ state }}: {% if let Some(url) = url %}[{{ incident.title }}]({{ url }}){% else %}{{ incident.title }}{% endif %}{% if let Some(service) = incident.service %} · {{ service }}{% endif %} · {{ incident.source }}
{% endfor %}{% if more > 0 %}- and {{ more }} more
{% endif %}
