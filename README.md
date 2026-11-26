# Cabinochas

App móvil para reservar cabinas de estudio del RCSMM a través del Aulario de Codex.

- `index.html`: la app (Reservar, Mis cabinas, Automático, Normas). Se publica con GitHub Pages.
- `worker/worker.js`: el servidor puente (Cloudflare Worker). Entra en Codex con el usuario de cada persona, lee las cabinas libres y hace las reservas.

## Poner en marcha el servidor (desde el navegador, sin instalar nada)

1. Entra en dash.cloudflare.com → **Workers & Pages** → **Create** → **Create Worker**. Llámalo `cabinochas` y pulsa **Deploy**.
2. Pulsa **Edit code**, borra todo y pega el contenido de `worker/worker.js`. Pulsa **Deploy**.
3. En el Worker → **Settings** → **Variables and Secrets** → **Add** → tipo **Secret**, nombre `SECRET`, valor: una frase larga inventada. Guarda.
4. (Reserva automática) **Storage & Databases → KV → Create**, nombre `CABINOCHAS`. Luego en el Worker → **Settings → Bindings → Add → KV namespace**, nombre de variable `KV`, elige `CABINOCHAS`.
5. (Reserva automática) En el Worker → **Settings → Triggers → Cron Triggers → Add**: `5 * * * *`.
6. Copia la dirección del Worker (`https://cabinochas.TU-NOMBRE.workers.dev`) y ponla en `index.html`, en la línea `const API='';`.

## Seguridad

La contraseña no se guarda en ningún servidor en claro: viaja cifrada (AES-GCM con `SECRET`) dentro del token que guarda el móvil. Para la reserva automática, ese token cifrado se guarda en KV.
