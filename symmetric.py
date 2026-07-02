from cryptography.fernet import Fernet
from cryptography.fernet import InvalidToken

print("======================================================================================")
print(" CRIPTOGRAFÍA SIMÉTRICA")
print("======================================================================================")
print(" Qué es?")
print(" Es un método en el que se utiliza UNA ÚNICA y misma clave secreta")
print(" tanto para cifrar el mensaje como para descifrarlo.")
print(" 1. La Clave Secreta:")
print("  Debe ser compartida de forma segura entre el emisor y el receptor.")
print("  Cualquiera que intercepte o robe esta clave podrá leer los mensajes.")

print("\nCómo funciona?")
# ==========================================
# Generación de la Llave Secreta
# ==========================================
print("\n======================================================================================")
print(" Generación de la Llave Secreta")
print("======================================================================================")
# Generamos una llave aleatoria de 32 bytes en formato Base64
llave_simetrica = Fernet.generate_key()
print(f"Llave secreta generada exitosamente.\n SECRETA: {llave_simetrica[:15]}...\n")

# Inicializamos el "motor" de cifrado con nuestra llave
f = Fernet(llave_simetrica)

# ==========================================
# Cifrado
# ==========================================
print("======================================================================================")
print(" Cifrado")
print("  Usando Fernet, que internamente usa el algoritmo AES.")
print("======================================================================================")
mensaje_original = b"Reporte financiero confidencial"

print(f"\nMensaje Original: '{mensaje_original.decode('utf-8')}'\n")
print(" Para cifrar el mensaje usamos nuestra llave secreta.")

# Ciframos el mensaje. Fernet le añade automáticamente seguridad.
mensaje_cifrado = f.encrypt(mensaje_original)
print(f"-> Mensaje cifrado: {mensaje_cifrado[:20]}...\n")


# ==========================================
# Descifrado 
# ==========================================
print("======================================================================================")
print(" Descifrado")
print("  El receptor necesita usar exactamente la MISMA llave secreta.")
print("======================================================================================")

print("\n CASO 1: Si la llave con la que se cifro es CORRECTA")
# Intentamos descifrar asumiendo que tenemos la llave correcta
try:
    mensaje_descifrado = f.decrypt(mensaje_cifrado)
    print(f"-> Mensaje descifrado con exito: '{mensaje_descifrado.decode('utf-8')}'")
except InvalidToken:
    print("-> La llave es incorrecta o el mensaje fue alterado.")


print("\n CASO 2: Si la llave con la que se cifro es INCORRECTA")
# Intentamos descifrar con una llave incorrecta
llave_del_atacante = Fernet.generate_key()
f_atacante = Fernet(llave_del_atacante)
try:
    mensaje_descifrado = f_atacante.decrypt(mensaje_cifrado)
    print(f"-> Mensaje descifrado con exito: '{mensaje_descifrado.decode('utf-8')}'")
except InvalidToken:
    print("-> La llave es incorrecta o el mensaje fue alterado.")


print("\n======================================================================================")
print(" VENTAJAS:")
print("  Es extremadamente rápida y eficiente computacionalmente. Ideal para cifrar")
print("  grandes volúmenes de datos, archivos pesados o discos duros completos.\n")
print(" DESVENTAJAS:")
print("  El 'Problema de distribución de clave'. ¿Cómo le envías esta única llave al")
print("  receptor a través de internet sin que alguien la intercepte en el camino?")
print("======================================================================================")