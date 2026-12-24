# How the middleware fits a product

## How separate it is

The middleware is two containers of its own, in its own folder, started on its own. It is the same software for
every client and every product. **No product code changes, and no product is rebuilt.** The product does not know
the middleware exists.

| | Before | After |
| --- | --- | --- |
| Product code, images, database | as installed | the same |
| Product's compose file | publishes its ports | those `ports:` lines are removed (one edit) |
| Address the app calls | `server:8101` | `server:8101`, now answered by the middleware |
| What the product receives | the app's request | the same request: path, host name, login, cookies, files, WebSockets |

If the product's ports cannot be handed over, the app can call `server:8080/v1/...` instead. Then the app's server
address has to change, and the old ports still go around the licence.

## What it needs to know about a product

One small text file per product, such as `products/argus.toml`. Innefu fills it in **once per product, not per
client**, signs it, and ships it. The issuer reads the same file to know what can be sold.

| It needs | Example | Why |
| --- | --- | --- |
| Code, name, and the parts sold separately | `argus`: analytics, nlp, etl | these go into licences |
| Each address the app calls: container name, port inside it, port outside | `nginx-v1`, 80, 8101 | to pass requests on, and take over the port |
| Which paths belong to which part, if parts share an address | `/nlp/` is the NLP part | to refuse only what was not bought |
| Containers that must stop without a licence | `innefu-etl` | work that runs without anyone calling it |
| Largest upload and slowest answer | 50 MB, 60 s | so that big files and long reports are not cut off |

It does **not** need: source code, database access, passwords, API documentation, or anything about users.

A client whose containers have other names corrects them in one file on that server, `config/site.toml`.

### Adding a product

```bash
cp products/sample.toml products/newproduct.toml        # fill it in
python3 scripts/sign_product.py --check products/newproduct.toml
python3 scripts/sign_product.py products/newproduct.toml          # -> dist/products/newproduct.product
cd deploy/office && docker compose run --rm -T issuer issuer-cli add-product --file - < ../../products/newproduct.toml
```

At the client: `./innefu.sh add-product newproduct.product`, then a licence that covers it. When a file changes
later, raise `revision`; a server refuses a file older than one it has already used.

### Questions for the product team

1. `docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Ports}}'` from an installed server.
2. Which addresses and ports does the app call? Which paths belong to parts that are sold separately?
3. Which containers do work by themselves, without a request from the app?
4. Largest upload, and longest time a request may take?
5. Does the app use HTTPS? If yes, who has the certificate?
6. Does anything use a connection other than HTTP or WebSocket, such as gRPC or a direct database connection?
7. What does the app show the user when a request is answered with status 402?

## What is real and what is a stand-in

| Real: goes to a client | Stand-in: only on our test server |
| --- | --- |
| `licence-manager` and `enforcer` images | `standin/argus/`: seven containers that answer with fixed text, instead of Argus |
| `deploy/client/`: compose file, installer, readme | `standin/sample/`: an invented second product |
| the issuer in `deploy/office/` | the issuer's test users, passwords and self-signed certificate |
| the format and signing of product files | **the values in `products/argus.toml`: every one marked ASSUMED is a guess** |

So what has been shown is that the middleware works in front of *a* product with this shape. It has not run in
front of the real Argus.

## What it cannot do

- **Parts without a path of their own cannot be told apart.** `ocr` and `export` can be sold today, but nothing
  enforces them until the Argus team says which paths or containers they are.
- **Only HTTP and WebSocket.** gRPC and direct database connections do not pass through it.
- **The app decides what the user sees.** Without a licence the middleware answers 402 with a message. Whether the
  app shows that message or a general error is up to the app.
- **Only containers can be stopped.** Work done by a program outside Docker is not stopped.
- **The product sees the middleware's network address** as the caller. The real one is in `X-Forwarded-For`. This
  matters only if the product limits access by address.
- **It guards the door, not the product.** Someone with root on the server can still reach the product's containers
  directly on the Docker network, or point `site.toml` somewhere else.
- **A product update can bring its ports back.** If the product's new compose file publishes them again, its nginx
  cannot start, because the middleware holds the port. The `ports:` lines have to stay out of the shipped file.
