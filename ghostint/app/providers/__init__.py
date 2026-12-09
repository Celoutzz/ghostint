from .abuseipdb import AbuseIPDB
from .abusech import MalwareBazaar, ThreatFox, URLhaus
from .dns import DNSResolver
from .geo import IPGeo
from .greynoise import GreyNoise
from .otx import OTX
from .urlscan import UrlScan
from .virustotal import VirusTotal

ALL_PROVIDERS = [VirusTotal(), AbuseIPDB(), GreyNoise(), URLhaus(), MalwareBazaar(), ThreatFox(), OTX(), UrlScan(), IPGeo(), DNSResolver()]
