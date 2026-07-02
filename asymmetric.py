from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes

print("======================================================================================")
print(" CRIPTOGRAFÍA ASIMÉTRICA")
print("======================================================================================")
print(" Qué es?")
print(" Para solucionar el problema de enviar o compartir la clave privada,")
print(" la criptografía asimétrica utiliza un par de claves matemáticamente vinculadas")
print(" 1. Una Clave Pública:")
print("  Se la puedes dar a cualquier persona en el mundo sin ningun problema,")
print("  como si fuera tu dirección de correo electrónico.")
print(" 2. Una Clave Privada:")
print("  Esta debe mantenerse en absoluto secreto.")
print("  Solo tú debes tenerla, como la contraseña de tu correo.")

print("\nCómo funciona?")
# ======================================
# Generación de Claves
# ======================================
print("\n======================================================================================")
print(" Primero generamos las llaves pública y privada")
print("======================================================================================")
# Generamos la llave privada
llave_privada = rsa.generate_private_key( # Motor matemático que genera la llave privada
    public_exponent=65537,  # Exponente primo acordado para RSA                         'documentación'
    key_size=2048,          # Tamaño de la llave en bits (mínimo recomendado 2048 bits) 'documentación'
)
print(f"Llave privada generada exitosamente.\n SECRETA: {str(llave_privada.private_numbers().d)[:5]}...")
# Extraemos la llave pública para compartirla
llave_publica = llave_privada.public_key()
print(f"Llave pública generada exitosamente.\n PÚBLICA: {str(llave_publica.public_numbers().n)[:5]}...\n")

# ======================================
# Para autenticidad (Firmas Digitales)
# ======================================
print("======================================================================================")
print(" 1ER USO AUTENTICIDAD (Firmas Digitales)")
print("  Uno de los usos de la criptografía es garantizar la autenticidad de un mensaje.")
print("  Para ello, se usan las firmas digitales. Y como funcionan?")
print("======================================================================================")
mensaje_original = b"Sanchez presidente"
firma_digital_fake = b"firma falsa"

print(f"\nMensaje: '{mensaje_original.decode('utf-8')}'\n")
print(" Para verificar la autenticidad del mensaje original,")
print(" se genera una firma digital usando la llave privada del remitente.")
# Usamos la llave privada para firmar el mensaje
firma_digital = llave_privada.sign(
    mensaje_original,
    padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH
    ),
    hashes.SHA256()
)
print(f"\nFirma digital generada: {firma_digital[:10]}...\n")

print(" Para verificar la autenticidad del mensaje,")
print(" el receptor usa la llave pública del remitente.")

print("\n CASO 1:  Si la firma es válida, el mensaje es auténtico y no ha sido modificado.")
# Usamos la llave pública para verificar la firma digital
try:
    llave_publica.verify(
        firma_digital,
        mensaje_original,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    print("-> La firma es válida y el mensaje es auténtico.")
except:
    print("-> La firma es inválida. El mensaje pudo ser interceptado o modificado")

print("\n CASO 2:  Si la firma es inválida, el mensaje pudo ser interceptado o modificado.")
# Usamos firma falsa para ver el caso contrario
try:
    llave_publica.verify(
        firma_digital_fake,
        mensaje_original,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    print("-> La firma es válida y el mensaje es auténtico.")
except:
    print("-> La firma es inválida. El mensaje pudo ser interceptado o modificado")

# ======================================
# Para confidencialidad (Cifrado)
# ======================================
print("\n======================================================================================")
print(" 2DO USO CONFIDENCIALIDAD (Cifrado)")
print("  Otro de los usos de la criptografía es garantizar la confidencialidad de un mensaje.")
print("  Para ello, se usan los cifrados. Y como funcionan?")
print("======================================================================================")
mensaje_original = b"Keiko presidenta"

print(f"\nMensaje Nuevo: '{mensaje_original.decode('utf-8')}'\n")
print(" Para cifrar un mensaje y garantizar su confidencialidad,")
print(" se usa la llave pública del receptor.")
# Ciframos usando la llave publica
mensaje_cifrado = llave_publica.encrypt(
    mensaje_original,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
print(f"\n-> Mensaje cifrado ('ilegible'): {mensaje_cifrado[:10]}\n")

print(" Y ahora para descifrar el mensaje?,")
print(" solo la llave privada del receptor puede descifrarlo.")
# Desciframos usando la llave privada
mensaje_descifrado = llave_privada.decrypt(
    mensaje_cifrado,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
print(f"\n-> Mensaje descifrado: {mensaje_descifrado.decode('utf-8')}")

print("\n======================================================================================")
print(" VENTAJAS:")
print("  Resuelve de maravilla el problema de compartir claves a través de canales inseguros\n")

print(" DESVENTAJAS:")
print("  Es un proceso matemático mucho más complejo, por lo que es bastante más lento que")
print("  la criptografía SIMETRICA. No sirve para cifrar grandes archivos.")
print("======================================================================================")
