Simple HTTP server and a sniffer written in Python with Flask and scapy.  
  
## The idea  
We have three main components: client(s), server, and a sniffer.  

Server starts and holds a basic HTTP server with a form. Client(s) connect to the server and fill in the form. At the same time sniffer listens to all TCP traffic on the network and filters passed credentials to the HTTP form.

In the end everything gets visualized on website's own route.  
  
To demonstrate that the credentials get stolen from raw packets and not some saved location we save a hash from each new registration. In a following manner.  
```json
[
  {
    "name": "carlo",
    "salt": "5d8d0e7a005325bd00cb3b8519a5fc73",
    "hash": "467ac0eb64e6c9fc48b125eee6af69f59f2375932abfcf3115c31b57b9f5638e",
    "created_at": "2026-12-04T17:56:50"
  }
]
```  
## Usage  
#### General
```bash
$ pip install -r requirements.txt
```

#### The server part.
```bash
$ chmod +x server.py
$ ./server.py
```
And it now listens on port 8080.  
  
#### The sniffer part.  
```bash
$ chmod +x sniffer.py  
# ./sniffer.py  
```  
This will make the script listen on the same port as the server and read incoming and outgoing TCP packets on both loopback and wifi interfaces.  
  
## WebUI  
Server listens on all available interfaces for communication. However, it is recommended for clients to use Wi-Fi interface to send packets to the server. And to properly utilize dumped json files server should use the loopback interface.    
  
Therefore, for clients the main form is found on *http://lan-ip:8080* and for the server it is *http://127.0.0.1:8080*.  
There is also a page for visualization that can be found under */visualizer*.   
  
## Recommended configuration 
The best way to show off the process is to start both the sniffer and the server, and open locally visualizer while also preserving the terminal logs and requests. 
  
Guests should be handed the form and they could see how their requests get stolen and visualized.  

![](images/example.png)

---
Noted problems   
- modern browser don't allow a user to blindly access a local ip address, so whoever opens a page should allow a browser to scan a network for the server
