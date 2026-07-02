from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes

print("======================================================================================")
print(" ENFOQUE HÍBRIDO")
print("======================================================================================")
print(" En la práctica, los sistemas unen lo mejor de ambos mundos:")
print(" 1. Usan criptografía asimétrica al principio solo para ponerse de acuerdo")
print("    y compartirse una clave secreta de forma segura.")
print(" 2. Una vez que ambos tienen esa clave secreta, cambian a la criptografía")
print("    simétrica para enviarse todos los datos pesados a gran velocidad.")

# =====================================================================
# Generación de Claves
# =====================================================================
llave_simetrica = Fernet.generate_key()

print(f"\nLlave simetrica generada exitosamente.\n SIMETRICA: {llave_simetrica[:15]}...\n")

llave_privada = rsa.generate_private_key( 
    public_exponent=65537,
    key_size=2048,
)
print(f"Llave privada generada.\n SECRETA: {str(llave_privada.private_numbers().d)[:5]}...")

llave_publica = llave_privada.public_key()
print(f"Llave pública generada.\n PÚBLICA: {str(llave_publica.public_numbers().n)[:5]}...\n")


# =====================================================================
# INTERCAMBIO DE LA LLAVE
# =====================================================================
print(" Usamos la llave pública del receptor para 'envolver' la llave simétrica.")
llave_simetrica_cifrada = llave_publica.encrypt(
    llave_simetrica,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
print(f"-> Llave Simetrica envuelta en RSA (Asimetrica): {llave_simetrica_cifrada[:15]}...\n")

print(" Descifras el paquete con su llave privada.")
llave_simetrica_descifrada = llave_privada.decrypt(
    llave_simetrica_cifrada,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
print(f"-> Extrae la llave simetrica: {llave_simetrica_descifrada.decode('utf-8')[:15]}...\n")