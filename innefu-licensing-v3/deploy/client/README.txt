INNEFU LICENSING MIDDLEWARE

This folder holds the licensing middleware only. The products (Argus and others) are installed separately and are
not changed by it. Everything works offline.

FIRST TIME
  1. Copy this folder to the server, for example to /opt/innefu-licensing, and open a terminal there.
  2. sudo ./innefu.sh prepare
     This finds the products and writes server-request.txt. Nothing that is running is touched.
  3. Give server-request.txt to Innefu. Compare the check code on the screen with the one in the portal.
  4. With the licence file you get back:  sudo ./innefu.sh start licence.lic

LATER
  renewal            sudo ./innefu.sh licence FILE
  another product    sudo ./innefu.sh add-product FILE.product   then the new licence
  how is it doing    sudo ./innefu.sh status

HTTPS
  Put the certificate and key in config/tls/ as cert.pem and key.pem, then: sudo ./innefu.sh start

If a container has another name on this server, the script says which one. Correct it in config/site.toml and run
the same command again. That is the only file you may need to edit.
