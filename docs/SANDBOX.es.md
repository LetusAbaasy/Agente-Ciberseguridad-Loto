[English](SANDBOX.md) | [Español](SANDBOX.es.md)

# Sandbox de comandos con Docker

`loto sandbox run` ejecuta un vector de argumentos en una imagen Docker ya disponible localmente. No descarga imágenes, no inicia un shell de forma implícita ni contacta objetivos.

```powershell
loto sandbox run --image agente-loto-mcp:local --command python --arg=-c --arg="print('sintetico')"
```

Usa `--arg` una vez por argumento. Ante valores que parecen opciones, usa el prefijo `--arg=` (por ejemplo, `--arg=-c`) para que el parser de la CLI no los confunda con opciones del sandbox. Como alternativa, `--command-json` acepta un array JSON de cadenas. `--input <ruta>` lee un archivo local y envía sus bytes por stdin; no monta el archivo en el contenedor.

Los valores predeterminados son timeout de 30 segundos, 256 MiB de memoria, un CPU, 64 procesos, límite de entrada de 8 MiB y límite de salida de 1 MiB por stream. Se pueden ajustar dentro de los rangos que valida el runner. Un código de salida distinto de cero, timeout, exceso de salida o error de limpieza devuelve un código de salida CLI distinto de cero y un resultado JSON estructurado.

El runner solicita `--network=none`, filesystem raíz de solo lectura, cero mounts del host o variables de entorno reenviadas, UID 65534, descarte de capacidades Linux, `no-new-privileges`, recursos acotados y `/tmp` pequeño con `noexec`. Elimina el contenedor después de la ejecución, también cuando se excede el timeout o el límite de salida.

Es aislamiento de contenedor Docker, no una VM ni una frontera certificada para código hostil. El contenedor comparte el kernel y el daemon Docker del host, no se verifica la procedencia de la imagen y el runner depende del perfil seccomp predeterminado de Docker. Usa imágenes locales confiables y entradas sintéticas; no lo uses como único control para código hostil o cargas de producción. El sandbox no autoriza ni realiza escaneos de red, incluido Metasploitable3.
