import os

from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand

from apps.accounts.models import RolUsuario, Usuario


class Command(BaseCommand):
    help = (
        "Recover access to a Central account when the email reset can't be used. Reads RESET_PASSWORD_EMAIL and "
        "RESET_PASSWORD_NEW from the environment and sets that password on the existing account (all its sessions end). "
        "With RESET_PASSWORD_CREAR_SUPERUSUARIO=true it creates a superusuario if the email has no account. "
        "Runs on every start and does nothing unless both variables are set. Delete both variables after the first start."
    )

    def handle(self, *args, **opts):
        correo = os.environ.get("RESET_PASSWORD_EMAIL", "").strip().lower()
        password = os.environ.get("RESET_PASSWORD_NEW", "")
        if not correo or not password:
            return
        try:
            validate_password(password)
        except ValidationError as e:
            self.stderr.write("restablecer_password: contraseña rechazada: " + " ".join(e.messages))
            return
        u = Usuario.objects.filter(correo__iexact=correo).first()
        if u is None:
            if os.environ.get("RESET_PASSWORD_CREAR_SUPERUSUARIO", "").lower() != "true":
                self.stderr.write(f"restablecer_password: no existe {correo}. Con RESET_PASSWORD_CREAR_SUPERUSUARIO=true se crea.")
                return
            Usuario.objects.create_superuser(correo, password, nombre_pila=os.environ.get("BOOTSTRAP_SUPERUSER_NAME", "Superusuario"), correo_verificado=True)
            self.stdout.write(f"restablecer_password: creado superusuario {correo}. Borra RESET_PASSWORD_NEW de las variables.")
            return
        if u.rol not in (RolUsuario.SUPERUSUARIO, RolUsuario.ADMIN):
            self.stderr.write("restablecer_password: solo cuentas de administrador o superusuario.")
            return
        from apps.accounts.views import revocar_sesiones

        u.set_password(password)
        u.activo = True
        u.requiere_cambio_password = False
        u.save()
        revocar_sesiones(u)
        self.stdout.write(f"restablecer_password: contraseña de {correo} actualizada. Borra RESET_PASSWORD_NEW de las variables.")
