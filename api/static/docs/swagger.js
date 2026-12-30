/* Starts Swagger UI. A separate file, so that the page needs no inline script. */
if (!window.SwaggerUIBundle) {
  document.querySelector(".docs-message").textContent = "The API reference could not be loaded. Reload the page to try again.";
  throw new Error("Swagger UI did not load");
}

window.ui = SwaggerUIBundle({
  url: "/api/openapi.json",
  dom_id: "#swagger-ui",
  deepLinking: true,
  displayRequestDuration: true,
  tryItOutEnabled: true,
  defaultModelsExpandDepth: 0,
  // The default asks validator.swagger.io for a badge, which the policy blocks
  validatorUrl: null
});
