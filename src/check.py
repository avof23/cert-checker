"""
The script checks all certificates in a particular directory, reads the Not After attribute.
If there are less than the specified number of days left until this date, it generates a message.

"""

import os
import argparse
import configparser
import smtplib
import ssl
from datetime import datetime as dt
from datetime import timedelta
from email.message import EmailMessage

from OpenSSL import crypto


parser = argparse.ArgumentParser(description="Check expire certificate")
parser.add_argument('-c', '--config', type=str, help='get configuration from file')

args = parser.parse_args()
config = configparser.ConfigParser()
now = dt.now()
config_path = args.config if args.config else "../conf/config.ini"

if os.path.exists(config_path):
    config.read(config_path, encoding="utf-8")
    work_path = config["options"]["path"].split(sep=":")
    days_before_expire = int(config["options"]["days"])
    days_older_cert = int(config["options"]["older_days"])
    cert_extension = config["options"]["cert_ext"]
    alert_type = config["options"]["alert_type"]

    if "mail" in config:
        mail_cfg = config["mail"]
        email_receiver = mail_cfg.get("email").strip()
        smtp_server = mail_cfg.get("smtp", "").strip()
        port = mail_cfg.getint("port", fallback=25)
        email_sender = mail_cfg.get("sender", "").strip()
        smtp_user = mail_cfg.get("user", "").strip()
        smtp_password = mail_cfg.get("password", "")
        smtp_security = mail_cfg.get("security", "starttls").strip().lower()
        insecure_tls = mail_cfg.getboolean("insecure_tls", fallback=False)
else:
    work_path = "."
    days_before_expire = 5
    days_older_cert = -14
    cert_extension = ".crt"
    alert_type = "console"


def _is_expiring(expires_at: dt) -> bool:
    days_left = expires_at - now
    return days_left <= timedelta(days=days_before_expire) and days_left.days > days_older_cert


def check_cert(cert_path: str, pem_data: str | None = None) -> tuple:
    """
    Function read certificate from openssl lib, get NotAfter date.
    Return tuple with 2 value: True/False certificate validation test and date not after
    :param cert_path: path to the certificate to be verified
    :return: tuple of result validation and Date NotAfter
    """
    if pem_data is None:
        with open(cert_path, encoding="utf-8") as fcrt:
            pem_data = fcrt.read()

    cert = crypto.load_certificate(crypto.FILETYPE_PEM, pem_data)
    notafter = dt.strptime(cert.get_notAfter().decode('ascii'), '%Y%m%d%H%M%SZ')
    return (not _is_expiring(notafter)), notafter


def check_crl(crl_path: str, pem_data: str | None = None) -> tuple:
    if pem_data is None:
        with open(crl_path, encoding="utf-8") as fcrl:
            pem_data = fcrl.read()

    crl = crypto.load_crl(crypto.FILETYPE_PEM, pem_data)
    next_update_raw = crl.get_nextUpdate()
    if not next_update_raw:
        return True, None

    next_update = dt.strptime(next_update_raw.decode("ascii"), "%Y%m%d%H%M%SZ")
    return (not _is_expiring(next_update)), next_update

def _build_message(cert_name: str, date_expiration: dt, recipients: list[str]) -> EmailMessage:
    alertmsg = (
        f"The Certificate {cert_name} Not after: {date_expiration},\n"
        f"left: {date_expiration - now}.\n"
        f"Pleace generate new certificate for user!"
    )
    msg = EmailMessage()
    msg["From"] = email_sender
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = "Openvpn certificate expiration Alert"
    msg.set_content(alertmsg)
    return msg


def _deliver_smtp(msg: EmailMessage, recipients: list[str]) -> None:
    context = (
        ssl._create_unverified_context()
        if insecure_tls
        else ssl.create_default_context()
    )

    mode = smtp_security
    if mode == "auto":
        mode = "tls" if port == 465 else "starttls"

    if mode == "tls":
        with smtplib.SMTP_SSL(smtp_server, port, timeout=15, context=context) as server:
            if smtp_user:
                server.login(smtp_user, smtp_password)
            server.send_message(msg, from_addr=email_sender, to_addrs=recipients)
    elif mode == "starttls":
        with smtplib.SMTP(smtp_server, port, timeout=15) as server:
            server.ehlo()
            server.starttls(context=context)
            server.ehlo()
            if smtp_user:
                server.login(smtp_user, smtp_password)
            server.send_message(msg, from_addr=email_sender, to_addrs=recipients)
    elif mode == "plain":
        with smtplib.SMTP(smtp_server, port, timeout=15) as server:
            server.ehlo()
            if smtp_user:
                server.login(smtp_user, smtp_password)
            server.send_message(msg, from_addr=email_sender, to_addrs=recipients)
    else:
        raise ValueError(f"Unsupported mail security mode: {smtp_security}")


def send_email(cert_name: str, date_expiration: dt, item_type: str = "Certificate") -> None:
    """
    The function generate notification and send via email or console
    :param cert_name: Certificate file name for notification
    :param date_expiration: Date NotAfter
    :return: None
    """
    alertmsg = (f'The {item_type} {cert_name} Not after: {date_expiration},\n'
               f'left: {date_expiration - now}.\n'
               f'Pleace generate new {item_type}!')
    if alert_type == "email":
        recipients = [r.strip() for r in email_receiver.split(",") if r.strip()]
        if not recipients:
            raise ValueError("No valid recipients in [mail] email")
        msg = _build_message(cert_name, date_expiration, recipients)
        _deliver_smtp(msg, recipients)
    else:
        print(alertmsg)


def scaning_certs(certs_path: str) -> int:
    """
    The function scan certs folder and call to validation function and
    send notification function
    :param certs_path: Folder with contain certificates
    :return: Int - exit code
    """
    if not os.path.exists(certs_path):
        print(f'path to certificate is not exist {certs_path}')
        return 1
    with os.scandir(path=certs_path) as fileobject:
        for file in fileobject:
            if not file.is_file() or cert_extension not in file.name:
                continue
            with open(file.path, encoding="utf-8") as fobj:
                pem_data = fobj.read()

            if "-----BEGIN X509 CRL-----" in pem_data:
                ok, exp_date = check_crl(file.path, pem_data)
                if not ok and exp_date is not None:
                    send_email(file.name, exp_date, item_type="CRL")
            elif "-----BEGIN CERTIFICATE-----" in pem_data:
                ok, exp_date = check_cert(file.path, pem_data)
                if not ok:
                    send_email(file.name, exp_date, item_type="Certificate")
            else:
                print(f"Skip unknown PEM/file: {file.name}")
    return 0


for path in work_path:
    print(f'Processing dir {path}')
    scaning_certs(path)
