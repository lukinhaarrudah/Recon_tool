import argparse
import requests
import concurrent.futures
import urllib3
import sys

# Desabilitar avisos de certificados SSL inválidos (comum em testes de Bug Bounty)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class SimpleRecon:
    def __init__(self, domain, threads, output_file):
        self.domain = domain
        self.threads = threads
        self.output_file = output_file
        self.subdomains = set()
        self.alive_urls = []

    def banner(self):
        b = """
    ____                           ______            __ 
   / __ \___  _________  ____     /_  __/___  ____  / / 
  / /_/ / _ \/ ___/ __ \/ __ \     / / / __ \/ __ \/ /  
 / _, _/  __/ /__/ /_/ / / / /    / / / /_/ / /_/ / /   
/_/ |_|\___/\___/\____/_/ /_/    /_/  \____/\____/_/    
                                                        
        """
        print(b)
        print(f"[*] Alvo principal: {self.domain}")
        print(f"[*] Threads configuradas: {self.threads}")
        print("-" * 50)

    def fetch_crtsh(self):
        print("[*] Buscando subdomínios no crt.sh...")
        try:
            url = f"https://crt.sh/?q=%25.{self.domain}&output=json"
            response = requests.get(url, timeout=20)
            if response.status_code == 200:
                data = response.json()
                for entry in data:
                    name = entry['name_value']
                    # O crt.sh às vezes retorna múltiplos subdomínios juntos separados por newline
                    if '\n' in name:
                        for sub in name.split('\n'):
                            self.subdomains.add(sub.strip().lower())
                    else:
                        self.subdomains.add(name.strip().lower())
            print(f"[+] Subdomínios encontrados via crt.sh: {len(self.subdomains)}")
        except Exception as e:
            print(f"[-] Erro ao consultar o crt.sh: {e}")

    def fetch_hackertarget(self):
        print("[*] Buscando subdomínios no HackerTarget...")
        try:
            url = f"https://api.hackertarget.com/hostsearch/?q={self.domain}"
            response = requests.get(url, timeout=15)
            if response.status_code == 200:
                for line in response.text.split('\n'):
                    if ',' in line:
                        sub = line.split(',')[0].strip().lower()
                        if self.domain in sub:
                            self.subdomains.add(sub)
            print(f"[+] Total de subdomínios únicos até agora: {len(self.subdomains)}")
        except Exception as e:
            print(f"[-] Erro ao consultar o HackerTarget: {e}")

    def probe_url(self, sub):
        url_https = f"https://{sub}"
        url_http = f"http://{sub}"

        try:
            # Tenta HTTPS primeiro
            r = requests.get(url_https, timeout=5, verify=False)
            result = f"{url_https} [{r.status_code}]"
            print(f"[LIVE] {result}")
            return result
        except requests.exceptions.RequestException:
            # Fallback para HTTP
            try:
                r = requests.get(url_http, timeout=5)
                result = f"{url_http} [{r.status_code}]"
                print(f"[LIVE] {result}")
                return result
            except:
                pass
        return None

    def attack(self):
        self.banner()
        
        # 1. Enumeração
        self.fetch_crtsh()
        self.fetch_hackertarget()

        if not self.subdomains:
            print("[-] Nenhum subdomínio encontrado. Saindo...")
            sys.exit(0)

        # 2. Probing (Verificar quais estão vivos)
        print("\n[*] Iniciando HTTP/HTTPS probing...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            # Mapeia a função probe_url para todos os subdomínios encontrados usando threads
            results = executor.map(self.probe_url, self.subdomains)
            
            for res in results:
                if res:
                    self.alive_urls.append(res)
        
        print("-" * 50)
        print(f"[*] Concluído! Foram encontrados {len(self.alive_urls)} hosts vivos.")

        # 3. Output
        if self.output_file:
            try:
                with open(self.output_file, 'w') as f:
                    for url in self.alive_urls:
                        f.write(url + '\n')
                print(f"[+] Resultados salvos em: {self.output_file}")
            except Exception as e:
                print(f"[-] Erro ao salvar arquivo: {e}")

if __name__ == '__main__':
    # Configuração de argumentos de linha de comando para parecer profissional
    parser = argparse.ArgumentParser(description="Ferramenta básica de automação de Recon para Bug Bounty")
    parser.add_argument("-d", "--domain", required=True, help="Domínio alvo (ex: target.com)")
    parser.add_argument("-t", "--threads", type=int, default=15, help="Número de threads para o HTTP probing (default: 15)")
    parser.add_argument("-o", "--output", help="Arquivo para salvar o resultado dos subdomínios vivos")
    
    args = parser.parse_args()

    recon = SimpleRecon(args.domain, args.threads, args.output)
    recon.attack()
