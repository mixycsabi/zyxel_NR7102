import base64
import json
import ssl
import urllib.request
import http.cookiejar
from datetime import timedelta
import logging

from homeassistant.components.sensor import SensorEntity, SensorDeviceClass, SensorStateClass
from homeassistant.const import UnitOfTemperature, SIGNAL_STRENGTH_DECIBELS, SIGNAL_STRENGTH_DECIBELS_MILLIWATT
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, CoordinatorEntity
from .const import DOMAIN, CONF_HOST, CONF_USERNAME, CONF_PASSWORD

_LOGGER = logging.getLogger(__name__)
SCAN_INTERVAL = timedelta(seconds=60)

SENSORS = [
    ("ca_combination", "CA Combination", None, None, None, "mdi:vector-combine"),
    ("rssi", "Cellular RSSI", SIGNAL_STRENGTH_DECIBELS_MILLIWATT, SensorDeviceClass.SIGNAL_STRENGTH, SensorStateClass.MEASUREMENT, None),
    ("sinr", "Cellular SINR", SIGNAL_STRENGTH_DECIBELS, SensorDeviceClass.SIGNAL_STRENGTH, SensorStateClass.MEASUREMENT, None),
    ("cqi", "Channel Quality Indicator", None, None, SensorStateClass.MEASUREMENT, "mdi:signal-cellular-3"),
    ("site_id", "Site ID", None, None, None, "mdi:transmission-tower"),
    ("cell_id", "Cell ID", None, None, None, "mdi:access-point"),
    ("tac", "TAC", None, None, None, "mdi:map-marker-radius"),
    ("cpu_temp", "CPU Temperature", UnitOfTemperature.CELSIUS, SensorDeviceClass.TEMPERATURE, SensorStateClass.MEASUREMENT, None),
    ("ambient_temp", "Ambient Temperature", UnitOfTemperature.CELSIUS, SensorDeviceClass.TEMPERATURE, SensorStateClass.MEASUREMENT, None),
    ("sdx_temp", "SDX Temperature", UnitOfTemperature.CELSIUS, SensorDeviceClass.TEMPERATURE, SensorStateClass.MEASUREMENT, None),
]

def fetch_zyxel_data(host, username, password):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(cj),
        urllib.request.HTTPSHandler(context=ctx)
    )

    def req(url, data=None):
        headers = {"Content-Type": "application/json"} if data else {}
        encoded = json.dumps(data).encode("utf-8") if data else None
        r = urllib.request.Request(url, data=encoded, headers=headers)
        with opener.open(r, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8")

    def get_obj(oid):
        try:
            _, raw = req(f"{host}/cgi-bin/DAL?oid={oid}")
            obj = json.loads(raw).get("Object", {})
            return obj[0] if isinstance(obj, list) and obj else (obj if isinstance(obj, dict) else {})
        except Exception:
            return {}

    encoded_pw = base64.b64encode(password.encode("utf-8")).decode("utf-8")
    req(f"{host}/UserLogin", {
        "Input_Account": username,
        "Input_Passwd": encoded_pw,
        "RememberPassword": 0,
        "authMethod": "Local"
    })

    cell = get_obj("cellwan_status")
    sys_stat = get_obj("system_status")
    therm = get_obj("thermal_status")

    data = {
        "ca_combination": cell.get("INTF_CA_COMBINATION") or cell.get("SCC_Info"),
        "rssi": cell.get("RSSI") or cell.get("NR_RSSI") or cell.get("LTE_RSSI"),
        "sinr": cell.get("SINR") or cell.get("NR_SINR") or cell.get("LTE_SINR"),
        "cqi": cell.get("CQI") or cell.get("NR_CQI") or cell.get("LTE_CQI"),
        "site_id": cell.get("X_ZYXEL_SiteID") or cell.get("SiteID"),
        "cell_id": cell.get("X_ZYXEL_CellID") or cell.get("CellID"),
        "tac": cell.get("X_ZYXEL_TAC") or cell.get("TAC"),
        "cpu_temp": sys_stat.get("CPUTemperature") or therm.get("cpu_temperature") or sys_stat.get("Temperature"),
        "ambient_temp": sys_stat.get("AmbientTemperature") or therm.get("ambient_temperature") or sys_stat.get("BoardTemperature"),
        "sdx_temp": cell.get("Temperature") or therm.get("sdx_temperature") or sys_stat.get("ModemTemperature"),
    }

    try:
        req(f"{host}/cgi-bin/UserLogout", {})
    except Exception:
        pass

    return data

async def async_setup_entry(hass, entry, async_add_entities):
    host = entry.data[CONF_HOST].rstrip("/")
    username = entry.data[CONF_USERNAME]
    password = entry.data[CONF_PASSWORD]

    async def async_update_data():
        return await hass.async_add_executor_job(fetch_zyxel_data, host, username, password)

    coordinator = DataUpdateCoordinator(
        hass,
        _LOGGER,
        name=DOMAIN,
        update_method=async_update_data,
        update_interval=SCAN_INTERVAL,
    )
    await coordinator.async_config_entry_first_refresh()

    entities = [
        ZyxelLightSensor(coordinator, entry, key, name, unit, dev_class, state_class, icon)
        for key, name, unit, dev_class, state_class, icon in SENSORS
    ]
    async_add_entities(entities)

class ZyxelLightSensor(CoordinatorEntity, SensorEntity):
    def __init__(self, coordinator, entry, key, name, unit, dev_class, state_class, icon):
        super().__init__(coordinator)
        self._key = key
        self._attr_name = f"Zyxel {name}"
        self._attr_unique_id = f"{entry.entry_id}_{key}"
        self._attr_native_unit_of_measurement = unit
        self._attr_device_class = dev_class
        self._attr_state_class = state_class
        self._attr_icon = icon

    @property
    def native_value(self):
        return self.coordinator.data.get(self._key) if self.coordinator.data else None
