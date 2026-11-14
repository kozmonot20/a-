import time
import socket
import scapy.all as scapy

def cihaz_adi_bul(ip):
    """Cihazın ağdaki adını (Hostname) çözmeye çalışır."""
    try:
        isim, veri, ip_listesi = socket.gethostbyaddr(ip)
        return isim
    except socket.herror:
        return "Bilinmeyen Cihaz"

def aktif_ag_araliklarini_bul():
    """Bilgisayardaki aktif ağ arayüzlerini ve bunlara ait IP aralıklarını (Subnet) tespit eder."""
    ag_araliklari = set()
    arayuzler = scapy.get_if_list()
    
    for arayuz in arayuzler:
        try:
            ip = scapy.get_if_addr(arayuz)
            if ip and ip != "0.0.0.0" and not ip.startswith("127."):
                parcalar = ip.split('.')
                alt_ag = f"{parcalar[0]}.{parcalar[1]}.{parcalar[2]}.0/24"
                ag_araliklari.add(alt_ag)
        except Exception:
            pass
            
    return list(ag_araliklari)

def ag_tara(ip_araligi):
    """Belirtilen yerel IP aralığındaki aktif cihazları ARP ile listeler."""
    print(f"[*] {ip_araligi} aralığı taranıyor, lütfen bekleyin...")
    
    arp_istek = scapy.ARP(pdst=ip_araligi)
    yayin = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    arp_istek_paketi = yayin/arp_istek
    
    cevaplananlar, cevaplanmayanlar = scapy.srp(arp_istek_paketi, timeout=2, verbose=False)
    
    cihaz_listesi = []
    for gonderilen, alinan in cevaplananlar:
        isim = cihaz_adi_bul(alinan.psrc)
        if not any(c['ip'] == alinan.psrc for c in cihaz_listesi):
            cihaz_listesi.append({"ip": alinan.psrc, "mac": alinan.hwsrc, "isim": isim})
        
    return cihaz_listesi

def dis_ag_aktif_mi(hedef_ip):
    """Dış ağdaki bir hostun aktif olup olmadığını TCP SYN ile kontrol eder."""
    try:
        # Dış ağda ARP çalışmayacağı için HTTP (80) portuna TCP paketi atarak kontrol eder
        paket = scapy.IP(dst=hedef_ip)/scapy.TCP(dport=80, flags="S")
        yanit = scapy.sr1(paket, timeout=2, verbose=False)
        if yanit is not None:
            return True
    except Exception:
        pass
    return False

def hedefe_giden_arayuzu_bul(hedef_ip):
    """Scapy'nin yönlendirme tablosundan hedef IP'ye ulaşmak için gereken en doğru arayüzü seçer."""
    try:
        arayuz_bilgisi = scapy.conf.route.route(hedef_ip)
        if arayuz_bilgisi:
            return arayuz_bilgisi
    except Exception:
        pass
    return None

def port_tara_agresif(hedef_ip, baslangic_port, bitis_port):
    """Soket kütüphanesi kullanarak port aralığını tarar (Güvenlik duvarlarına karşı daha kararlıdır)."""
    print(f"\n[*] {hedef_ip} için {baslangic_port}-{bitis_port} arası portlar taranıyor...")
    print("--------------------------------------------------")
    print("PORT\t\tDURUM\t\tSERVİS TAHMİNİ")
    print("--------------------------------------------------")
    
    servisler = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
        80: "HTTP", 110: "POP3", 135: "RPC", 139: "NetBIOS", 143: "IMAP",
        443: "HTTPS", 445: "SMB", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP"
    }

    for port in range(baslangic_port, bitis_port + 1):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.2) 
        
        sonuc = s.connect_ex((hedef_ip, port))
        if sonuc == 0:
            servis = servisler.get(port, "Bilinmeyen Servis")
            print(f"{port}/TCP\t\tAÇIK\t\t{servis}")
            
        s.close()
            
    print("--------------------------------------------------")
    print("[*] Port tarama işlemi tamamlandı.")

def paket_gonder(hedef_ip, secim, port, adet):
    """Seçilen protokol türüne göre kontrollü paketler gönderir."""
    print(f"\n[!] {hedef_ip} adresine paketler gönderiliyor...")
    
    aktif_arayuz = hedefe_giden_arayuzu_bul(hedef_ip)
    
    for i in range(1, adet + 1):
        try:
            if secim == 1:
                paket = scapy.IP(dst=hedef_ip)/scapy.TCP(dport=port, flags="S")
            elif secim == 2:
                paket = scapy.IP(dst=hedef_ip)/scapy.UDP(dport=port)/"AG_TEST_VERISI"
            elif secim == 3:
                paket = scapy.IP(dst=hedef_ip)/scapy.ICMP()
                
            if aktif_arayuz:
                scapy.send(paket, iface=aktif_arayuz, verbose=False)
            else:
                scapy.send(paket, verbose=False)
                
            print(f"[+] {i}. Paket gönderildi -> Hedef: {hedef_ip}")
            time.sleep(0.01)
            
        except Exception as e:
            print(f"[-] Paket gönderilirken hata oluştu: {e}")
            break
            
    print("[*] Paket gönderim işlemi tamamlandı.")

def ana_program():
    print("\n--- TARAMA MODU SEÇİN ---")
    print(" [1] Yerel Ağları Otomatik Tara (İç Ağ / LAN)")
    print(" [2] Dış Ağ / Uzak Sunucu Tara (İnternet / WAN)")
    try:
        mod_secim = int(input("Seçiminiz (1-2): "))
    except ValueError:
        print("[-] Geçersiz seçim.")
        return

    tum_cihazlar = []

    if mod_secim == 1:
        print("[*] Aktif yerel ağ arayüzleri aranıyor...")
        aktif_aglar = aktif_ag_araliklarini_bul()
        
        if not aktif_aglar:
            print("[-] Bilgisayarınızda aktif bir yerel ağ bağlantısı bulunamadı.")
            return
            
        print(f"[+] Tespit edilen yerel ağlar: {', '.join(aktif_aglar)}")
        for ag in aktif_aglar:
            bulunanlar = ag_tara(ag)
            tum_cihazlar.extend(bulunanlar)
            
    elif mod_secim == 2:
        hedef_dis_ip = input("Taramak istediğiniz dış IP veya alan adını girin (Örn: 8.8.8.8 veya ornek.com): ")
        if not hedef_dis_ip.strip():
            print("[-] Boş değer girilemez.")
            return
        try:
            cozulmus_ip = socket.gethostbyname(hedef_dis_ip)
            print(f"[+] Çözümlenen Hedef IP: {cozulmus_ip}")
            
            print("[*] Hedefin erişilebilirliği kontrol ediliyor...")
            if dis_ag_aktif_mi(cozulmus_ip):
                print("[+] Hedef yanıt veriyor.")
            else:
                print("[!] Hedef doğrudan yanıt vermiyor (Güvenlik duvarı paketleri düşürüyor olabilir).")
            
            tum_cihazlar.append({"ip": cozulmus_ip, "mac": "Dış Ağ (MAC Alınamaz)", "isim": hedef_dis_ip})
        except socket.gaierror:
            print("[-] Geçersiz IP adresi veya alan adı çözümlenemedi.")
            return
    else:
        print("[-] Geçersiz seçim.")
        return

    if not tum_cihazlar:
        print("[-] Ağda aktif cihaz bulunamadı. Yönetici (Administrator) olarak çalıştırdığınızdan emin olun.")
        return

    print("\n--- HEDEF LİSTESİ ---")
    for indeks, cihaz in enumerate(tum_cihazlar):
        print(f"[{indeks}] IP: {cihaz['ip']} \t Adı: {cihaz['isim']} \t MAC: {cihaz['mac']}")
        
    try:
        secim_cihaz = int(input("\nİşlem yapmak istediğiniz hedefin numarasını seçin: "))
        if secim_cihaz < 0 or secim_cihaz >= len(tum_cihazlar):
            print("[-] Geçersiz seçim.")
            return
            
        secilen_ip = tum_cihazlar[secim_cihaz]['ip']
        print(f"[+] Seçilen Hedef: {secilen_ip}")
        
        print("\n--- YAPMAK İSTEDİĞİNİZ İŞLEMİ SEÇİN ---")
        print(" [1] Standart Portları Tara (1-1024)")
        print(" [2] Belirli Bir Porta/Protokole Paket Gönder")
        islem_secim = int(input("Seçiminiz (1-2): "))
        
        if islem_secim == 1:
            port_tara_agresif(secilen_ip, 1, 1024)
            
        elif islem_secim == 2:
            print("\n--- PAKET TÜRÜ SEÇİN ---")
            print(" [1] TCP SYN Paketi")
            print(" [2] UDP Paketi")
            print(" [3] ICMP (Ping) Paketi")
            secim_paket = int(input("Seçiminiz (1-3): "))
            
            if secim_paket < 1 or secim_paket > 3:
                print("[-] Geçersiz paket türü.")
                return
                
            hedef_port = 80
            if secim_paket == 1 or secim_paket == 2:
                hedef_port = int(input("Hedef portu girin (Örn: 80, 443, 8080): "))
                if hedef_port < 1 or hedef_port > 65535:
                    print("[-] Geçersiz port numarası.")
                    return
                
            paket_adedi = int(input("Kaç adet paket gönderilsin? (Örn: 5): "))
            if paket_adedi <= 0:
                print("[-] Paket adedi en az 1 olmalıdır.")
                return
                
            paket_gonder(secilen_ip, secim_paket, hedef_port, paket_adedi)
        else:
            print("[-] Geçersiz işlem seçimi.")
            
    except ValueError:
        print("[-] Lütfen sadece sayısal değerler girin.")

if __name__ == "__main__":
    ana_program()
