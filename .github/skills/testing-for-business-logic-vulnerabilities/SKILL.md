---
name: pruebas-de-vulnerabilidades-de-logica-de-negocio
description: Identifica manualmente fallas en la lógica de negocio de aplicaciones —manipulación de precios,
  omisión de flujos de trabajo de varios pasos y escalada de privilegios— interceptando y modificando
  solicitudes con Burp Suite, yendo más allá de lo que detectan los escáneres de vulnerabilidades automatizados.
  Úsese para flujos de pago/carrito de comercio electrónico, sistemas de cupones y recompensas, o cualquier evaluación
  donde los escáneres encuentren poco pero las reglas de negocio requieran escrutinio.
domain: cybersecurity
subdomain: web-application-security
tags:
- pruebas-de-penetracion
- logica-de-negocio
- owasp
- seguridad-web
- burpsuite
- pruebas-manuales
nist_csf:
- PR.PS-01
- ID.RA-01
- PR.DS-10
- DE.CM-01
mitre_attack:
- T1190
- T1059.007
- T1505.003
- T1083
- T1068
---

# Pruebas de Vulnerabilidades de Lógica de Negocio

## Cuándo Usar

- Durante pruebas de penetración autorizadas cuando los escáneres automatizados han encontrado pocas vulnerabilidades técnicas
- Al evaluar plataformas de comercio electrónico para detectar manipulaciones de precios, carrito y flujos de pago
- Para probar flujos de trabajo de varios pasos (registro, pago, procesos de aprobación) en busca de oportunidades de omisión
- Al evaluar funciones con límite de tasa como vales, cupones, referencias y sistemas de recompensas
- Durante evaluaciones de seguridad de aplicaciones financieras, sistemas de votación o cualquier aplicación con reglas de negocio críticas

## Requisitos Previos

- **Autorización**: Acuerdo escrito de pruebas de penetración que cubra pruebas de lógica de negocio
- **Burp Suite Professional**: Para interceptar y modificar flujos de solicitudes de varios pasos
- **Comprensión de la aplicación**: Conocimiento exhaustivo de los flujos de trabajo de negocio previstos de la aplicación
- **Múltiples cuentas de prueba**: Cuentas con diferentes niveles de privilegio y estados
- **DevTools del navegador**: Para examinar la lógica de validación del lado del cliente
- **Documentación**: Requisitos de negocio o historias de usuario que describan el comportamiento esperado

## Flujo de Trabajo

### Paso 1: Mapear Flujos de Trabajo y Reglas de Negocio

Documente todos los procesos críticos de negocio y sus restricciones esperadas.

```
# Critical business flows to map:
# 1. Registration/Onboarding flow
#    - Email verification requirements
#    - Account approval process
#    - Role assignment logic

# 2. E-commerce/Purchase flow
#    - Product selection → Cart → Checkout → Payment → Confirmation
#    - Price calculation logic
#    - Discount/coupon application
#    - Quantity limits
#    - Shipping cost calculation

# 3. Authentication/Authorization flow
#    - Login → MFA → Dashboard
#    - Password reset → Token → New password
#    - Role escalation/approval

# 4. Financial transactions
#    - Balance check → Transfer → Confirmation
#    - Withdrawal limits
#    - Currency conversion

# Document expected constraints:
# - Minimum order amounts
# - Maximum quantity per item
# - Coupon usage limits (one per user)
# - Referral reward caps
# - Withdrawal daily limits
# - Account verification requirements before certain actions
```

### Paso 2: Probar Manipulación de Precios y Cantidades

Intercepte y modifique los valores de precio, cantidad y total en las solicitudes.

```bash
# Test negative quantity
curl -s -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"product_id": 1, "quantity": -1, "price": 99.99}' \
  "https://target.example.com/api/cart/add"

# Test zero price
curl -s -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"product_id": 1, "quantity": 1, "price": 0}' \
  "https://target.example.com/api/cart/add"

# Test extremely large quantity
curl -s -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"product_id": 1, "quantity": 999999999}' \
  "https://target.example.com/api/cart/add"

# Test decimal/float manipulation
curl -s -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"product_id": 1, "quantity": 0.001, "price": 0.01}' \
  "https://target.example.com/api/cart/add"

# Test integer overflow
curl -s -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"product_id": 1, "quantity": 2147483647}' \
  "https://target.example.com/api/cart/add"

# Modify total amount directly in checkout request
# Intercept in Burp and change total from 299.99 to 0.01
curl -s -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"cart_id": "abc123", "total": 0.01, "payment_method": "card"}' \
  "https://target.example.com/api/checkout"
```

### Paso 3: Probar Omisión de Pasos en Flujos de Trabajo

Intente omitir pasos obligatorios en procesos de varios pasos.

```bash
# Skip email verification
# Instead of: Register → Verify email → Access dashboard
# Try: Register → Access dashboard directly
curl -s -H "Authorization: Bearer $UNVERIFIED_TOKEN" \
  "https://target.example.com/api/dashboard"

# Skip payment step
# Instead of: Cart → Shipping → Payment → Confirmation
# Try: Cart → Confirmation (skip payment)
curl -s -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"cart_id": "abc123", "shipping_address": "123 Main St"}' \
  "https://target.example.com/api/orders/confirm"

# Skip MFA step
# Instead of: Login → MFA → Dashboard
# Try: Login → Dashboard (skip MFA)
# After successful password auth, directly access protected resources

# Skip approval process
# Instead of: Submit request → Manager approval → Access granted
# Try: Submit request → Access granted (skip approval)

# Repeat a step that should be one-time
# Apply same coupon code multiple times
for i in $(seq 1 5); do
  curl -s -X POST \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"coupon_code": "DISCOUNT50"}' \
    "https://target.example.com/api/cart/apply-coupon"
  echo "Attempt $i"
done
```

### Paso 4: Probar Condiciones de Carrera en la Lógica de Negocio

Explote ventanas de tiempo en el procesamiento concurrente de solicitudes.

```bash
# Race condition on coupon application
# Send multiple identical requests simultaneously
for i in $(seq 1 10); do
  curl -s -X POST \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"coupon_code": "ONETIME50"}' \
    "https://target.example.com/api/cart/apply-coupon" &
done
wait

# Race condition on balance transfer
# If user has $100, try to transfer $100 to two accounts simultaneously
curl -s -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"to": "user_b", "amount": 100}' \
  "https://target.example.com/api/transfer" &

curl -s -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"to": "user_c", "amount": 100}' \
  "https://target.example.com/api/transfer" &
wait

# Race condition on reward claiming
# Using Burp Turbo Intruder for precise timing:
# 1. Send request to Turbo Intruder
# 2. Use race condition script template
# 3. Send 20+ requests simultaneously
# 4. Check if reward was claimed multiple times
```

### Paso 5: Probar Abuso de Sistemas de Referencias y Recompensas

Encuentre formas de explotar funciones promocionales y mecanismos de recompensa.

```bash
# Self-referral: refer your own email
curl -s -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"referral_email": "myown@email.com"}' \
  "https://target.example.com/api/referrals/invite"

# Referral code reuse across multiple accounts
# Create multiple accounts and use same referral code

# Coupon stacking: apply multiple discount codes
curl -s -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"coupon_codes": ["SAVE10", "WELCOME20", "VIP50"]}' \
  "https://target.example.com/api/cart/apply-coupons"

# Abuse free trial: re-register with same details
# Test if email+1@domain.com or email@domain.com bypass duplicate detection

# Gift card / credit manipulation
# Buy gift card with gift card balance (circular)
# Apply gift card with value > purchase price (get change as credit)

# Test reward point manipulation
# Earn points on order → Cancel order → Keep points
curl -s -X POST \
  -H "Authorization: Bearer $TOKEN" \
  "https://target.example.com/api/orders/12345/cancel"
# Check if reward points from order 12345 were revoked
```

### Paso 6: Probar Lógica de Roles y Permisos

Evalúe la lógica de autorización para escalada de privilegios a través de procesos de negocio.

```bash
# Role escalation via registration parameter
curl -s -X POST \
  -H "Content-Type: application/json" \
  -d '{"email":"test@test.com","password":"Test1234!","role":"admin"}' \
  "https://target.example.com/api/auth/register"

# Organization tenant boundary testing
# User in Org A tries to access Org B resources via business workflows
curl -s -X POST \
  -H "Authorization: Bearer $TOKEN_ORG_A" \
  -H "Content-Type: application/json" \
  -d '{"org_id": "org_b_id", "action": "view_reports"}' \
  "https://target.example.com/api/reports"

# Test for privilege retention after role downgrade
# Admin → Regular user: can they still access admin functions?
# Employee → Terminated: can they still access company resources?

# Test invitation/delegation abuse
# Invite user with higher privileges than inviter has
curl -s -X POST \
  -H "Authorization: Bearer $REGULAR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"email":"new@test.com","role":"admin"}' \
  "https://target.example.com/api/users/invite"
```

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| **Falla de Lógica de Negocio** | Una vulnerabilidad en el flujo de trabajo o las reglas de la aplicación que permite acciones no previstas |
| **Manipulación de Precios** | Modificación de valores de precio, cantidad o total en solicitudes del lado del cliente |
| **Omisión de Flujo de Trabajo** | Salto de pasos obligatorios en un proceso de negocio de varios pasos |
| **Condición de Carrera** | Explotación del procesamiento concurrente de solicitudes para violar restricciones de negocio |
| **Escalada de Privilegios** | Obtención de permisos superiores mediante la manipulación de procesos de negocio |
| **Pruebas Negativas** | Pruebas con valores inesperados (negativo, cero, nulo, extremo) |
| **Manipulación de Estado** | Cambio del estado de la aplicación en un orden no previsto por la lógica de negocio |

## Herramientas y Sistemas

| Herramienta | Propósito |
|-------------|-----------|
| **Burp Suite Professional** | Interceptación, modificación y prueba de secuencias de solicitudes |
| **Burp Turbo Intruder** | Envío de solicitudes a alta velocidad para pruebas de condiciones de carrera |
| **Burp Sequencer** | Análisis de aleatoriedad de tokens para pruebas de referencias predecibles |
| **OWASP ZAP** | Alternativa de código abierto para pruebas basadas en proxy |
| **Postman** | Pruebas de flujos de trabajo con ejecutores de colecciones y variables de entorno |
| **Scripts personalizados** | Scripts en Python/bash para pruebas automatizadas de lógica de negocio |

## Escenarios Comunes

### Escenario 1: Acumulación de Códigos de Cupón
Un sitio de comercio electrónico permite aplicar múltiples códigos de cupón. Al acumular "WELCOME10", "SAVE20" y "VIP30", el descuento total supera el precio del producto, lo que resulta en un saldo negativo o un pedido gratuito.

### Escenario 2: Condición de Carrera en Transferencia de Fondos
Una aplicación bancaria verifica el saldo antes de la transferencia pero no bloquea la cuenta. Enviar dos transferencias simultáneas de $1000 desde un saldo de $1000 provoca que ambas tengan éxito, creando dinero de la nada.

### Escenario 3: Anulación de Precio en el Pago
El flujo de pago envía el importe total en el cuerpo POST. Interceptar y cambiar el total de $499.99 a $0.01 resulta en un pedido exitoso al precio manipulado.

### Escenario 4: Reutilización de Token de Restablecimiento de Contraseña
El flujo de restablecimiento de contraseña genera un token de un solo uso pero no lo invalida después de usarlo. El mismo token puede utilizarse repetidamente para restablecer la contraseña.

## Formato de Salida

```
## Business Logic Vulnerability Finding

**Vulnerability**: Price Manipulation in Checkout Flow
**Severity**: Critical (CVSS 9.1)
**Location**: POST /api/checkout - `total` parameter
**OWASP Category**: A04:2021 - Insecure Design

### Reproduction Steps
1. Add item to cart (price: $499.99)
2. Proceed to checkout
3. Intercept POST /api/checkout request in Burp
4. Modify "total" from 499.99 to 0.01
5. Forward the request; order completes at $0.01

### Business Rules Violated
| Rule | Expected | Actual |
|------|----------|--------|
| Server-side price calculation | Total computed server-side | Client-submitted total accepted |
| Coupon single use | One coupon per order | Same coupon applied 5 times |
| Negative quantity check | Quantity >= 1 | Quantity -1 accepted (credit issued) |
| Race condition on transfer | Balance checked atomically | Dual transfer exceeded balance |

### Impact
- Financial loss: orders processed at attacker-controlled prices
- Inventory loss: products shipped for $0.01
- Reward abuse: unlimited referral credits via self-referral
- Double-spending via race condition on transfers

### Recommendation
1. Perform all price calculations server-side; never trust client-submitted totals
2. Implement server-side validation for quantity (positive integers only)
3. Use database-level locks or atomic transactions for financial operations
4. Implement idempotency keys to prevent duplicate transaction processing
5. Rate-limit and log coupon applications, referral submissions, and transfers
```
