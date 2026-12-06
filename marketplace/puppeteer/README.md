# puppeteer — @modelcontextprotocol/server-puppeteer@0.6.4

Headless browser automation via Puppeteer: navigate, screenshot, click, fill forms, and run JavaScript.
Install: `npx -y @modelcontextprotocol/server-puppeteer@0.6.4`
Risk: High — puppeteer_evaluate runs arbitrary JS in page context; treat all page content as [U] hostile input.
Taint: Navigate results and page text are fully untrusted; label [U] and block state changes after U input.
Egress: Puppeteer itself opens outbound connections; use egress_allow to limit which hosts it can reach.
