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

def ag_tara(ip_araligi):
    """Belirtilen IP aralığındaki aktif cihazları ve isimlerini listeler."""
    print(f"\n[*] {ip_araligi} aralığı taranıyor, lütfen bekleyin...")
    
    arp_istek = scapy.ARP(pdst=ip_araligi)
    yayin = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    arp_istek_paketi = yayin/arp_istek
    
    cevaplananlar, cevaplanmayanlar = scapy.srp(arp_istek_paketi, timeout=3, verbose=False)
    
    cihaz_listesi = []
    for gonderilen, alinan in cevaplananlar:
        isim = cihaz_adi_bul(alinan.psrc)
        cihaz_listesi.append({"ip": alinan.psrc, "mac": alinan.hwsrc, "isim": isim})
        
    return cihaz_listesi

def port_tara_agresif(hedef_ip, baslangic_port, bitis_port):
    """Belirlenen port aralığını hızlıca tarar ve sadece AÇIK olanları gösterir."""
    print(f"\n[*] {hedef_ip} için {baslangic_port}-{bitis_port} arası portlar taranıyor...")
    print("--------------------------------------------------")
    print("PORT\t\tDURUM\t\tSERVİS TAHMİNİ")
    print("--------------------------------------------------")
    
    servisler = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
        80: "HTTP", 139: "NetBIOS", 443: "HTTPS", 445: "SMB", 3389: "RDP"
    }

    for port in range(baslangic_port, bitis_port + 1):
        try:
            syn_paketi = scapy.IP(dst=hedef_ip)/scapy.TCP(dport=port, flags="S")
            yanit = scapy.sr1(syn_paketi, timeout=0.1, verbose=False)
            
            if yanit is not None and yanit.haslayer(scapy.TCP):
                if yanit.getlayer(scapy.TCP).flags == 0x12: # SYN-ACK (AÇIK)
                    servis = servisler.get(port, "Bilinmeyen Servis")
                    print(f"{port}/TCP\t\tAÇIK\t\t{servis}")
            
            time.sleep(0.00000001)
        except Exception:
            pass
            
    print("--------------------------------------------------")
    print("[*] Port tarama işlemi tamamlandı.")

def paket_gonder(hedef_ip, secim, port, adet):
    """Seçilen protokol türüne göre kontrollü paketler gönderir."""
    print(f"\n[!] {hedef_ip} adresine paketler gönderiliyor...")
    
    for i in range(1, adet + 1):
        try:
            if secim == 1:
                paket = scapy.IP(dst=hedef_ip)/scapy.TCP(dport=port, flags="S")
                scapy.send(paket, verbose=False)
                print(f"[+] {i}. TCP SYN paketi gönderildi -> Port: {port}")
                
            elif secim == 2:
                paket = scapy.IP(dst=hedef_ip)/scapy.UDP(dport=port)/"AG_TEST_VERISI"
                scapy.send(paket, verbose=False)
                print(f"[+] {i}. UDP paketi gönderildi -> Port: {port}")
                
            elif secim == 3:
                paket = scapy.IP(dst=hedef_ip)/scapy.ICMP()
                scapy.send(paket, verbose=False)
                print(f"[+] {i}. ICMP (Ping) paketi gönderildi")
                
            # Paket gönderim hızını ayarlayan kritik sleep değeri (0.01 = 10ms)
            time.sleep(0.00000001)
            
        except Exception as e:
            print(f"[-] Paket gönderilirken hata oluştu: {e}")
            break
            
    print("[*] Paket gönderim işlemi tamamlandı.")

def ana_program():
    yerel_ag = "192.168.1.1/24" 
    cihazlar = ag_tara(yerel_ag)
    
    if not cihazlar:
        print("[-] Ağda aktif cihaz bulunamadı. Lütfen root/yönetici olarak çalıştırın.")
        return

    print("\n--- AĞDAKİ CİHAZLAR VE ADLARI ---")
    for indeks, cihaz in enumerate(cihazlar):
        print(f"[{indeks}] IP: {cihaz['ip']} \t Adı: {cihaz['isim']} \t MAC: {cihaz['mac']}")
        
    try:
        secim_cihaz = int(input("\nİşlem yapmak istediğiniz cihazın numarasını seçin: "))
        if secim_cihaz < 0 or secim_cihaz >= len(cihazlar):
            print("[-] Geçersiz cihaz seçimi.")
            return
            
        secilen_ip = cihazlar[secim_cihaz]['ip']
        print(f"[+] Seçilen Hedef: {secilen_ip} ({cihazlar[secim_cihaz]['isim']})")
        
        print("\n--- YAPMAK İSTEDİĞİNİZ İŞLEMİ SEÇİN ---")
        print(" [1] Tüm Standart Portları Tara (1-1024)")
        print(" [2] Belirli Bir Porta/Protokole Paket Gönder")
        islem_secim = int(input("Seçiminiz (1-2): "))
        
        if islem_secim == 1:
            # Tüm portları tarama modülü
            port_tara_agresif(secilen_ip, 1, 1024)
            
        elif islem_secim == 2:
            # Özelleştirilmiş paket gönderme modülü
            print("\n--- PAKET TÜRÜ SEÇİN ---")
            print(" [1] TCP SYN Paketi")
            print(" [2] UDP Paketi")
            print(" [3] ICMP (Ping) Paketi")
            secim_paket = int(input("Seçiminiz (1-3): "))
            
            gecerli_paketler = list(range(1, 4))
            if secim_paket not in gecerli_paketler:
                print("[-] Geçersiz paket türü.")
                return
                
            hedef_port = 80
            port_gerekenler = list(range(1, 3))
            if secim_paket in port_gerekenler:
                hedef_port = int(input("Hedef portu girin (Örn: 80, 443, 8080): "))
                
            paket_adedi = int(input("Kaç adet paket gönderilsin? (Örn: 5): "))
            
            paket_gonder(secilen_ip, secim_paket, hedef_port, paket_adedi)
        else:
            print("[-] Geçersiz işlem seçimi.")
            
    except ValueError:
        print("[-] Lütfen sadece sayısal değerler girin.")

if __name__ == "__main__":
    ana_program()
