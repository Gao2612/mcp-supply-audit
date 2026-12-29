/** Names worth imitating. A package that is itself on the list is never reported as a lookalike. */
export const POPULAR_NPM = new Set(
  `react react-dom next vue nuxt svelte angular preact solid-js lodash underscore express koa fastify hono axios node-fetch got request superagent undici
  chalk debug commander yargs minimist inquirer ora dotenv cross-env cross-spawn execa shelljs rimraf glob globby minimatch chokidar fs-extra graceful-fs
  typescript ts-node tsx esbuild webpack rollup vite parcel babel eslint prettier jest mocha chai vitest cypress playwright puppeteer puppeteer-core
  moment dayjs date-fns luxon uuid nanoid semver async bluebird rxjs immer redux react-redux zustand mobx zod joi ajv yup validator
  mongoose mongodb mysql mysql2 pg redis ioredis sequelize typeorm prisma knex sqlite3 better-sqlite3 socket.io socket.io-client ws
  jsonwebtoken bcrypt bcryptjs passport helmet cors body-parser cookie-parser multer morgan winston pino bunyan nodemailer
  ethers web3 viem wagmi bs58 bn.js elliptic crypto-js node-forge tweetnacl @solana/web3.js bip39 ethereumjs-util
  react-router react-router-dom styled-components tailwindcss postcss autoprefixer sass less bootstrap jquery d3 three chart.js
  electron electron-builder discord.js telegraf node-telegram-bot-api openai langchain ansi-styles strip-ansi supports-color color-convert
  color-name wrap-ansi ansi-regex is-arrayish error-ex simple-swizzle has-ansi slice-ansi colors faker event-stream ua-parser-js coa rc
  cheerio jsdom marked highlight.js handlebars ejs pug mustache sharp jimp canvas pdf-lib xlsx papaparse csv-parse form-data qs
  concurrently nodemon pm2 husky lint-staged lerna turbo nx gulp grunt browserify node-gyp node-pre-gyp node-ipc serialport
  @modelcontextprotocol/sdk @modelcontextprotocol/server-filesystem @modelcontextprotocol/server-github @modelcontextprotocol/server-memory
  @modelcontextprotocol/server-everything @modelcontextprotocol/server-sequential-thinking @modelcontextprotocol/inspector @playwright/mcp mcp-remote
  @anthropic-ai/sdk @anthropic-ai/claude-code @openai/codex @google/gemini-cli @google/generative-ai @upstash/context7-mcp firecrawl-mcp chrome-devtools-mcp
  fastmcp mcp-server-kubernetes @supabase/supabase-js @supabase/mcp-server-supabase @notionhq/notion-mcp-server @types/node`.split(/\s+/)
);

export const POPULAR_PYPI = new Set(
  `requests urllib3 numpy pandas scipy matplotlib scikit-learn tensorflow torch torchvision transformers keras pillow opencv-python flask django fastapi
  starlette uvicorn gunicorn aiohttp httpx websockets beautifulsoup4 lxml selenium scrapy playwright boto3 botocore awscli s3transfer google-auth
  google-cloud-storage azure-core azure-identity cryptography pycryptodome pyopenssl paramiko bcrypt passlib pyjwt python-jose certifi idna
  charset-normalizer chardet pyyaml toml tomli jinja2 markupsafe click typer rich colorama termcolor tqdm python-dateutil pytz tzdata
  sqlalchemy psycopg2 psycopg2-binary pymysql pymongo redis celery pika kafka-python pydantic pydantic-core attrs marshmallow setuptools wheel pip
  virtualenv poetry pipenv pytest tox coverage black flake8 mypy pylint isort ruff ipython jupyter notebook jupyterlab six packaging
  typing-extensions filelock platformdirs psutil pywin32 pyinstaller cython numba sympy networkx seaborn plotly streamlit gradio
  openai anthropic langchain langchain-core langgraph llama-index litellm tiktoken huggingface-hub sentence-transformers chromadb faiss-cpu
  web3 eth-account solana ccxt python-telegram-bot discord.py tweepy docker kubernetes ansible fabric invoke
  mcp fastmcp mcp-server-git mcp-server-fetch mcp-server-time mcp-server-sqlite markitdown markitdown-mcp uv nltk spacy ultralytics`.split(/\s+/)
);

/** Well-known agent skill names worth imitating. A skill that is itself on the list is never reported as a lookalike. */
export const POPULAR_SKILLS = new Set(
  `pdf docx xlsx pptx frontend-design code-review webapp-testing mcp-builder skill-creator canvas-design
  algorithmic-art brand-guidelines doc-coauthoring internal-comms slack-gif-creator theme-factory
  web-artifacts-builder brainstorming test-driven-development systematic-debugging using-superpowers
  writing-plans executing-plans requesting-code-review receiving-code-review verification-before-completion`.split(/\s+/)
);
