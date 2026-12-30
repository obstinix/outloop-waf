/* Starts ReDoc with the dashboard's colours, read from the variables in style.css. */
const token = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

Redoc.init("/api/openapi.json", {
  scrollYOffset: 52,
  hideDownloadButton: true,
  expandResponses: "200",
  theme: {
    colors: {
      primary: { main: token("--color-accent") },
      success: { main: token("--color-green") },
      warning: { main: token("--color-yellow") },
      error: { main: token("--color-red") },
      text: { primary: token("--gray-100"), secondary: token("--gray-300") },
      border: { dark: token("--gray-600"), light: token("--gray-700") },
      responses: {
        success: { color: token("--color-green"), backgroundColor: token("--color-green-bg"), tabTextColor: token("--color-green") },
        error: { color: token("--color-red"), backgroundColor: token("--color-red-bg"), tabTextColor: token("--color-red") }
      },
      http: {
        get: token("--color-green"), post: token("--color-accent"), delete: token("--color-red")
      }
    },
    schema: { nestedBackground: token("--gray-900"), typeNameColor: token("--gray-300"), linesColor: token("--gray-600") },
    typography: {
      fontSize: "14px",
      fontFamily: token("--font-sans"),
      headings: { fontFamily: token("--font-mono"), fontWeight: "500" },
      code: { fontFamily: token("--font-mono"), color: token("--gray-50"), backgroundColor: token("--gray-750") },
      links: { color: token("--color-accent-text"), visited: token("--color-accent-text"), hover: token("--gray-50") }
    },
    sidebar: { backgroundColor: token("--gray-900"), textColor: token("--gray-300"), activeTextColor: token("--gray-50") },
    rightPanel: { backgroundColor: token("--gray-900") },
    codeBlock: { backgroundColor: token("--gray-950") }
  }
}, document.getElementById("redoc"));
