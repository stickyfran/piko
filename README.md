# stickyfran/piko

Fuente personal de parches para [Morphe](https://morphe.software), con soporte para Instagram `458.0.0.58.163`.

## Añadir a Morphe

[➕ Añadir stickyfran/piko a Morphe](https://morphe.software/add-source?github=stickyfran/piko)

La fuente descarga el bundle desde `patches-bundle.json` y el `.mpp` desde la última release de este repositorio.

## Parches incluidos

- **Disable background processes and telemetry** (Instagram `458.0.0.58.163`)
  - Deshabilita componentes de background, analytics, proveedores de tracking y recepciones de arranque.
  - Anula los uploaders de analytics, el puente de muestreo de Falco y las llamadas a `FFSingletonJNILogger`.
  - Fuerza el refresco de componentes en cada arranque en frío.
  - Opción `Disable push services` (activada por defecto; desactiva FBNS/MQTT/FCM y las notificaciones).
  - Opción `Disable in-app browser sandbox processes` (desactivada por defecto para no romper enlaces internos).

## Compilar

```sh
./gradlew :patches:buildAndroid
```

El resultado queda en `patches/build/libs/patches-<version>.mpp`.
