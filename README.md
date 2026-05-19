# BTC Wallet Scanner MVP (Windows)

Script Python de solo lectura para escanear discos propios/autorizados y detectar
archivos potencialmente relacionados con recuperación de wallets (por ruta,
nombre/extensión y contenido textual).

> ⚠️ Uso exclusivo en equipos/discos propios o con autorización explícita.

## Requisitos

- Windows
- Python 3.10+

## Archivos

- `wallet_scan.py`: script principal
- `patterns.json`: configuración editable de rutas, keywords, regex y pesos

## Ejecución rápida

Desde la carpeta del proyecto:

```bash
python wallet_scan.py --drive D: --mode quick
```

## Ejecución profunda

```bash
python wallet_scan.py --drive D: --mode deep --max-read-mb 10 --threads 8
```

## Modo interactivo (sin --drive)

Si no pasás `--drive`, el script muestra unidades detectadas para elegir:

```bash
python wallet_scan.py --mode quick
```

## Parámetros útiles

- `--drive D:` unidad a escanear
- `--mode quick|deep` modo de escaneo
- `--patterns patterns.json` archivo de configuración
- `--max-read-mb 10` tamaño máximo por archivo para leer contenido
- `--threads 8` cantidad de hilos
- `--exclude "System Volume Information,$Recycle.Bin,Windows\WinSxS"` exclusiones
- `--top 300` máximo de resultados en consola
- `--save-csv` opcional: guarda CSV en `results/`
- `--min-score 30` filtra resultados con score bajo
- `--focus-text` limita a archivos textuales (ej. `.txt`, `.md`, `.json`, `.csv`, `.log`)

## Ejemplos completos (copiar/pegar)

### 1) Escaneo rápido en D:

```bash
python wallet_scan.py --drive D: --mode quick
```

### 2) Escaneo profundo en D: con 12 MB por archivo y 10 hilos

```bash
python wallet_scan.py --drive D: --mode deep --max-read-mb 12 --threads 10
```

### 3) Interactivo (elige unidad desde menú)

```bash
python wallet_scan.py --mode quick
```

### 4) Profundo en E:, mostrar solo top 150 resultados

```bash
python wallet_scan.py --drive E: --mode deep --top 150
```

### 5) Profundo en C: con exclusiones personalizadas

```bash
python wallet_scan.py --drive C: --mode deep --exclude "System Volume Information,$Recycle.Bin,Windows\WinSxS,Windows\Installer"
```

### 6) Rápido en F: y guardar también CSV

```bash
python wallet_scan.py --drive F: --mode quick --save-csv
```

### 7) Usar archivo de patrones personalizado

```bash
python wallet_scan.py --drive D: --mode deep --patterns patterns.json
```

### 8) Escaneo profundo más conservador (menos carga)

```bash
python wallet_scan.py --drive D: --mode deep --threads 4 --max-read-mb 6 --top 100
```

### 9) Escaneo profundo más agresivo (más cobertura)

```bash
python wallet_scan.py --drive D: --mode deep --threads 12 --max-read-mb 20 --save-csv --top 500
```

## Reducir ruido (muy recomendado)

Si te aparecen muchos archivos poco útiles, probá esta secuencia:

1) **Quick + score mínimo** (prioriza señales fuertes)

```bash
python wallet_scan.py --drive D: --mode quick --min-score 30 --top 120
```

1b) **Quick enfocado solo en texto** (ideal para buscar claves en notas)

```bash
python wallet_scan.py --drive D: --mode quick --focus-text --min-score 25 --top 150
```

2) Si sigue saliendo mucho, subí filtro:

```bash
python wallet_scan.py --drive D: --mode quick --min-score 45 --top 80
```

3) Para barrido completo pero filtrado:

```bash
python wallet_scan.py --drive D: --mode deep --min-score 40 --top 200 --save-csv
```

### ¿Qué pasa con los PDF?

- El scanner **no trae todos los PDF por defecto**.
- Solo los reporta si tienen alguna señal de interés (por ejemplo: nombre sospechoso, ruta conocida o score suficiente).
- En `quick`, ahora se filtra más fuerte: se priorizan archivos con señales fuertes (keywords/regex/ruta conocida), y se reduce el ruido de extensiones genéricas.
- Si usás `--focus-text`, los PDF directamente **no se evalúan**.

## Salida en consola

El reporte muestra:

- `SCORE`
- `SIZE(B)`
- `MODIFIED`
- `REASON`
- `PATH`

## Ajustar detección multilenguaje

Editá `patterns.json`:

- `content_keywords`: agregá palabras/frases (español, inglés, chino, etc.)
- `content_regex`: expresiones regulares extra
- `target_filenames` y `target_extensions`: nombres/extensiones objetivo
- `weights`: ponderación del score

## Ejemplo recomendado de uso

1. Correr `quick` para revisar candidatos iniciales.
2. Ajustar `patterns.json` según tus términos personales.
3. Correr `deep` para barrido completo.
