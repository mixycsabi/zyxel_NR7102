import base64
import json
import os
import ssl
import urllib.error
import urllib.request
from datetime import timedelta
import logging

from cryptography.hazmat.primitives import serialization, padding as sym_padding
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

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
    UpdateFailed,
)
from .const import (
    DOMAIN,
    CONF_HOST,
    CONF_USERNAME,
    CONF_PASSWORD,
    CONF_SCAN_INTERVAL,
    DEFAULT_SCAN_INTERVAL,
)

_LOGGER = logging.getLogger(__name__)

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

def parse_iv(iv_str, fallback_iv):
    if not iv_str:
        return fallback_iv
    try:
        if len(iv_str) == 32:
            return bytes.fromhex(iv_str)[:16]
    except ValueError:
        pass
    raw = base64.b64decode(iv_str)
    if len(raw) == 32:
        try:
            return bytes.fromhex(raw.decode("ascii"))[:16]
        except Exception:
            return raw[:16]
    return raw[:16]

def aes_encrypt(plaintext_bytes, key, iv):
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext_bytes) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    return base64.b64encode(encryptor.update(padded) + encryptor.finalize()).decode("utf-8")

def aes_decrypt(ciphertext_b64, key, iv):
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded = decryptor.update(base64.b64decode(ciphertext_b64)) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return (unpadder.update(padded) + unpadder.finalize()).decode("utf-8")

def fetch_zyxel_data(host, username, password):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
    except Exception:
        pass
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))

    def req(url, data=None, cookie=None):
        headers = {
            "Connection": "close",
            "Referer": f"{host}/",
            "Origin": host,
            "X-Requested-With": "XMLHttpRequest",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        if cookie:
            headers["Cookie"] = cookie
        encoded = json.dumps(data).encode("utf-8") if data is not None else None
        r = urllib.request.Request(url, data=encoded, headers=headers)
        try:
            with opener.open(r, timeout=25) as resp:
                raw_cookies = resp.headers.get_all("Set-Cookie") or []
                extracted_cookie = "; ".join(c.split(";")[0] for c in raw_cookies)
                return resp.status, resp.read().decode("utf-8"), extracted_cookie or cookie
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="ignore")
            raise RuntimeError(f"HTTP {e.code} itt: {url} | Válasz: {body[:200]}") from e

    session_cookie = None
    skey = None

    try:
        rsa_pem = None
        try:
            _, rsa_raw, _ = req(f"{host}/getRSAPublickKey")
            rsa_json = json.loads(rsa_raw)
            pub_key_str = rsa_json.get("RSAPublicKey", "")
            if pub_key_str and pub_key_str != "None":
                rsa_pem = pub_key_str.encode("utf-8")
        except Exception as err:
            _LOGGER.debug("RSA kulcs nem kérhető le, titkosítás nélkül próbálom: %s", err)

        encoded_pw = base64.b64encode(password.encode("utf-8")).decode("utf-8")
        login_obj = {
            "Input_Account": username,
            "Input_Passwd": encoded_pw,
            "RememberPassword": 0,
            "authMethod": "Local"
        }

        aes_key = os.urandom(32)
        aes_iv = os.urandom(16)

        if rsa_pem:
            public_key = serialization.load_pem_public_key(rsa_pem)
            encrypted_content = aes_encrypt(json.dumps(login_obj).encode("utf-8"), aes_key, aes_iv)
            encrypted_key = base64.b64encode(
                public_key.encrypt(base64.b64encode(aes_key), asym_padding.PKCS1v15())
            ).decode("utf-8")
            payload = {
                "content": encrypted_content,
                "key": encrypted_key,
                "iv": base64.b64encode(aes_iv).decode("utf-8")
            }
        else:
            payload = login_obj

        _, login_raw, session_cookie = req(f"{host}/UserLogin", payload)
        login_json = json.loads(login_raw)

        if "content" in login_json and rsa_pem:
            resp_iv = parse_iv(login_json.get("iv"), aes_iv)
            decrypted_login = aes_decrypt(login_json["content"], aes_key, resp_iv)
            login_json = json.loads(decrypted_login)

        if login_json.get("result") != "ZCFG_SUCCESS":
            raise RuntimeError(f"Login elutasítva: {login_json}")

        skey = login_json.get("sessionkey") or login_json.get("SessionKey")
        skey_param = f"&sessionkey={skey}" if skey else ""

        _, raw, session_cookie = req(f"{host}/cgi-bin/DAL?oid=status{skey_param}", cookie=session_cookie)
        parsed = json.loads(raw)

        if "content" in parsed and rsa_pem:
            resp_iv = parse_iv(parsed.get("iv"), aes_iv)
            parsed = json.loads(aes_decrypt(parsed["content"], aes_key, resp_iv))

        obj = parsed.get("Object", {})
        if isinstance(obj, list):
            obj = obj[0] if len(obj) > 0 and isinstance(obj[0], dict) else {}
        elif not isinstance(obj, dict):
            obj = {}

        cell_info = obj.get("CellIntfInfo", {})
        if isinstance(cell_info, list):
            cell_info = cell_info[0] if len(cell_info) > 0 and isinstance(cell_info[0], dict) else {}
        elif not isinstance(cell_info, dict):
            cell_info = {}

        data = {key: cell_info.get(key) for key, *_ in SENSORS}
        if all(value in (None, "") for value in data.values()):
            raise RuntimeError(
                f"Nincs cellaadat a válaszban. Object kulcsok: {list(obj)}, "
                f"CellIntfInfo kulcsok: {list(cell_info)}"
            )
        return data

    finally:
        if session_cookie:
            try:
                logout_url = f"{host}/cgi-bin/UserLogout"
                if skey:
                    logout_url += f"?sessionkey={skey}"
                req(logout_url, data={}, cookie=session_cookie)
            except Exception as err:
                _LOGGER.warning("Zyxel kijelentkezési hiba: %s", err)

async def async_setup_entry(hass, entry, async_add_entities):
    host = entry.data[CONF_HOST].rstrip("/")
    username = entry.data[CONF_USERNAME]
    password = entry.data[CONF_PASSWORD]
    scan_interval = entry.options.get(
        CONF_SCAN_INTERVAL,
        entry.data.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL),
    )

    async def async_update_data():
        try:
            return await hass.async_add_executor_job(
                fetch_zyxel_data, host, username, password
            )
        except Exception as err:
            raise UpdateFailed(f"Zyxel lekérdezési hiba: {err}") from err

    coordinator = DataUpdateCoordinator(
        hass,
        _LOGGER,
        name=DOMAIN,
        update_method=async_update_data,
        update_interval=timedelta(seconds=scan_interval),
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
        if val in (None, "", "N/A"):
            return None
        # Mértékegységes szenzor csak számot kaphat
        if self._attr_native_unit_of_measurement:
            try:
                return float(val)
            except (TypeError, ValueError):
                return None
        return val
