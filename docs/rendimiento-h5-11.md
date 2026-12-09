# Rendimiento de VIGIL con datos sintéticos

H5-11 mide los cuatro requisitos de la sección 10 del [diseño técnico](diseno-tecnico.md). Los tiempos corresponden a una ejecución local reproducible. La capacidad con datos reales requiere mediciones adicionales.

## Resultados del 9 de diciembre de 2026

Base de código para la medición: `4ef709c`. Docker Desktop sobre WSL2 x86-64
con 12 CPU lógicas y 15,46 GiB disponibles para Docker, Engine 29.9.3.
PostgreSQL 18.7, Python 3.12.16 y TShark 4.4.19. Los contenedores usaron una
red interna sin puertos de PostgreSQL publicados. TShark tuvo red desactivada,
raíz de solo lectura, 0,5 CPU, 384 MiB y 32 PID.

| Requisito | Medición | Resultado |
| --- | --- | --- |
| PCAP de 500 MB | 326 798 de 326 798 tramas en 83,877 s | `ok`. Con 500 000 001 bytes devolvió `too_large`. |
| Un millón de eventos en un caso | 1 000 000 persistidos en 146,788 s, unos 6 813 eventos/s | Cero registros no reconocidos. Tabla e índices ocuparon 584 327 168 bytes. La consulta paginada devolvió 100 eventos en 0,538 s y un cursor. |
| Tres investigaciones simultáneas | 0,373 s, 0,388 s y 0,380 s, con 0,373 s de solapamiento | Tres conexiones y tres casos distintos quedaron en `ANALIZADA` con integridad verificada. |
| Plazo de cinco minutos por herramienta | Error controlado a los 300,029 s con la sonda configurada a 300 s | Los siete límites del registro están entre 10 y 300 s. |

Estos datos corresponden a una captura con una conversación UDP y a
investigaciones de autenticación con muestras pequeñas. En las tres
investigaciones, la herramienta observada fue `logs.query`, con un máximo
de 0,024 s. La medición del millón de eventos corresponde a la ingesta
completa, que tiene su propio camino de ejecución. La sonda de vencimiento
verificó la respuesta al llamador. El hilo de prueba seguía pendiente en ese
momento y el arnés lo liberó al recibir el resultado.

## Método

- **PCAP de 500 MB.** El generador escribe 500 000 000 bytes de PCAP Ethernet/IPv4/UDP con tramas de hasta 1 514 bytes y direcciones reservadas para documentación. Mide el envío por cola, el análisis por TShark y la devolución del resultado. Comprueba el conteo de tramas y el rechazo al añadir un byte.
- **Un millón de eventos.** Genera un archivo de autenticación SSH y usa el parser Linux, la normalización, el guardado por lotes y el ledger del producto. El cronómetro empieza después de adjuntar el original e incluye el commit de ingesta. En una transacción posterior verifica el conteo persistido, el tamaño de la tabla con índices, una consulta de 100 eventos con cursor y la integridad del caso.
- **Tres investigaciones simultáneas.** Repite un escenario de autenticación sintético con tres casos distintos. Una barrera sincroniza el inicio después de abrir tres conexiones PostgreSQL. Mide hasta el commit de cada investigación y calcula el tiempo durante el cual las tres estuvieron activas. Comprueba el estado y el ledger de cada caso.
- **Cinco minutos por herramienta.** Comprueba los límites configurados del registro y provoca un vencimiento real con una herramienta sintética en espera. El arnés mide la devolución del error y libera el hilo después. La sonda espera sin hacer trabajo y corre durante las demás mediciones. El arnés admite hasta cinco segundos de margen por persistencia y planificación de hilos.

## Reproducción

Ejecuta desde la raíz del repositorio con Docker Compose. El archivo adicional despublica PostgreSQL y convierte la red del proyecto en una red interna. El ejecutor de TShark conserva su red desactivada y sus límites de producción. El proyecto de Compose, sus volúmenes y sus contraseñas son desechables.

```powershell
$project = 'vigil-h511-' + [guid]::NewGuid().ToString('N').Substring(0,8)
$repo = (Get-Location).Path
$settings = New-TemporaryFile
@(
    'POSTGRES_DB=vigil_h511'
    'POSTGRES_USER=vigil_owner'
    ('POSTGRES_PASSWORD=' + [guid]::NewGuid().ToString('N'))
    ('VIGIL_APP_PASSWORD=' + [guid]::NewGuid().ToString('N'))
    'VIGIL_INTEL_PROVIDERS='
    'OPENROUTER_API_KEY='
) | Set-Content -LiteralPath $settings.FullName -Encoding ascii
$bench = @('compose', '-p', $project, '--env-file', $settings.FullName,
    '-f', 'compose.yaml', '-f', 'scripts/h511.compose.yaml', '--profile', 'pcap')
try {
    docker @bench build app migrate tshark
    if ($LASTEXITCODE) { throw 'Falló la construcción' }
    docker @bench up -d --wait db tshark
    if ($LASTEXITCODE) { throw 'Falló el arranque' }
    docker @bench run --rm -T migrate
    if ($LASTEXITCODE) { throw 'Fallaron las migraciones' }
    docker @bench run --rm --no-deps -T -v "$repo/scripts:/bench/scripts:ro" `
        -v "$repo/evals:/bench/evals:ro" -w /bench app python -m scripts.benchmark_h511
    if ($LASTEXITCODE) { throw 'La medición falló o se incumplió un criterio' }
} finally {
    docker @bench down -v
    Remove-Item -LiteralPath $settings.FullName
}
```

La salida estándar es JSON. Usa un proyecto desechable nuevo en cada intento. La sonda de tiempo máximo añade un mínimo de cinco minutos a la ejecución.
