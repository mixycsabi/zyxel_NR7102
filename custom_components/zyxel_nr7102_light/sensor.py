import base64
import json
import ssl
import urllib.request
from datetime import timedelta
import logging

from homeassistant.components.sensor import (
    SensorEntity,
    SensorDeviceClass,
    SensorStateClass,
)
from homeassistant.const import (
    UnitOfTemperature,
    SIGNAL_STRENGTH_DECIBELS,
    SIGNAL_STRENGTH_DECIBELS_MILLIWATT,
    EntityCategory,
)
from homeassistant.helpers.entity import DeviceInfo
from homeassistant.helpers.update_coordinator import (
    DataUpdateCoordinator,
    CoordinatorEntity,
)
from .const import DOMAIN, CONF_HOST, CONF_USERNAME, CONF_PASSWORD

_LOGGER = logging.getLogger(__name__)
SCAN_INTERVAL = timedelta(seconds=60)

SENSORS = [
    ("CurrentAccessTechnology", "Access Technology", None, None, None, "mdi:signal-5g", None),
    ("X_ZYXEL_CA_COMBINATION", "CA Combination", None, None, None, "mdi:vector-combine", None),
    ("RSSI", "Cellular RSSI", SIGNAL_STRENGTH_DECIBELS_MILLIWATT, SensorDeviceClass.SIGNAL_STRENGTH, SensorStateClass.MEASUREMENT, None, None),
    ("X_ZYXEL_SINR", "Cellular SINR", SIGNAL_STRENGTH_DECIBELS, SensorDeviceClass.SIGNAL_STRENGTH, SensorStateClass.MEASUREMENT, None, None),
    ("X_ZYXEL_TEMPERATURE_CPU0", "CPU Temperature", UnitOfTemperature.CELSIUS, SensorDeviceClass.TEMPERATURE, SensorStateClass.MEASUREMENT, None, None),
    ("X_ZYXEL_TEMPERATURE_SDX", "SDX Modem Temperature", UnitOfTemperature.CELSIUS, SensorDeviceClass.TEMPERATURE, SensorStateClass.MEASUREMENT, None, None),
    ("X_ZYXEL_TEMPERATURE_AMBIENT", "Ambient Temperature", UnitOfTemperature.CELSIUS, SensorDeviceClass.TEMPERATURE, SensorStateClass.MEASUREMENT, None, None),
    ("X_ZYXEL_SiteID", "Site ID", None, None, None, "mdi:transmission-tower", EntityCategory.DIAGNOSTIC),
    ("X_ZYXEL_CellID", "Cell ID", None, None, None, "mdi:access-point", EntityCategory.DIAGNOSTIC),
    ("X_ZYXEL_TAC", "TAC", None, None, None, "mdi:map-marker-radius", EntityCategory.DIAGNOSTIC),
]

def fetch_zyxel_data(host, username, password):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))

    def req(url, data=None, cookie=None):
        headers = {}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if cookie:
            headers["Cookie"] = cookie
        encoded = json.dumps(data).encode("utf-8") if data is not None else None
        r = urllib.request.Request(url, data=encoded, headers=headers)
        with opener.open(r, timeout=8) as resp:
            # Összes Set-Cookie fejléc kinyerése (pl. Session=xyz)
            raw_cookies = resp.headers.get_all("Set-Cookie") or []
            extracted_cookie = "; ".join(c.split(";") for c in raw_cookies)
            return resp.status, resp.read().decode("utf-8"), extracted_cookie

    # 1. Bejelentkezés és a kapott Cookie + sessionkey elmentése
    encoded_pw = base64.b64encode(password.encode("utf-8")).decode("utf-8")
    _, login_raw, session_cookie = req(f"{host}/UserLogin", {
        "Input_Account": username,
        "Input_Passwd": encoded_pw,
        "RememberPassword": 0,
        "authMethod": "Local"
    })

    login_json = json.loads(login_raw)
    skey = login_json.get("sessionkey")
    skey_param = f"&sessionkey={skey}" if skey else ""

    # 2. Státusz lekérése az elmentett Cookie-val és sessionkey-vel
    _, raw, _ = req(f"{host}/cgi-bin/DAL?oid=status{skey_param}", cookie=session_cookie)
    parsed = json.loads(raw)

    obj = parsed.get("Object", {})
    if isinstance(obj, list):
        obj = obj if len(obj) > 0 and isinstance(obj, dict) else {}
    elif not isinstance(obj, dict):
        obj = {}

    cell_info = obj.get("CellIntfInfo", {})
    if isinstance(cell_info, list):
        cell_info = cell_info if len(cell_info) > 0 and isinstance(cell_info, dict) else {}
    elif not isinstance(cell_info, dict):
        cell_info = {}

    data = {key: cell_info.get(key) for key, *_ in SENSORS}

    # 3. Kijelentkezés ugyanazzal a Cookie-val
    try:
        logout_url = f"{host}/cgi-bin/UserLogout?sessionkey={skey}" if skey else f"{host}/cgi-bin/UserLogout"
        req(logout_url, {}, cookie=session_cookie)
    except Exception:
        pass

    return data

async def async_setup_entry(hass, entry, async_add_entities):
    host = entry.data[CONF_HOST].rstrip("/")
    username = entry.data[CONF_USERNAME]
    password = entry.data[CONF_PASSWORD]

    async def async_update_data():
        try:
            return await hass.async_add_executor_job(fetch_zyxel_data, host, username, password)
        except Exception as err:
            _LOGGER.warning("Zyxel lekérdezési hiba: %s", err)
            return {}

    coordinator = DataUpdateCoordinator(
        hass,
        _LOGGER,
        name=DOMAIN,
        update_method=async_update_data,
        update_interval=SCAN_INTERVAL,
    )
    await coordinator.async_refresh()

    entities = [
        ZyxelLightSensor(coordinator, entry, host, key, name, unit, dev_class, state_class, icon, category)
        for key, name, unit, dev_class, state_class, icon, category in SENSORS
    ]
    async_add_entities(entities)

class ZyxelLightSensor(CoordinatorEntity, SensorEntity):
    _attr_has_entity_name = True

    def __init__(self, coordinator, entry, host, key, name, unit, dev_class, state_class, icon, category):
        super().__init__(coordinator)
        self._key = key
        self._attr_name = name
        self._attr_unique_id = f"{entry.entry_id}_{key}"
        self._attr_native_unit_of_measurement = unit
        self._attr_device_class = dev_class
        self._attr_state_class = state_class
        self._attr_icon = icon
        self._attr_entity_category = category
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry.entry_id)},
            name="Zyxel NR7102",
            manufacturer="Zyxel",
            model="NR7102 5G Outdoor Router",
            configuration_url=host,
        )

    @property
    def native_value(self):
        if not self.coordinator.data:
            return None
        val = self.coordinator.data.get(self._key)
        return None if val == "" else val
