import os
from PIL import Image
import pillow_heif


class UtilCommands:
    """Mixin providing general utility commands."""

    def do_speak(self, message: str) -> None:
        """
        Print a message to the terminal.

        Usage: speak <message>   e.g. speak hello world
        """
        print(message if message else "Usage: speak <message>")

    def do_convertheiftopng(self, arg: str) -> None:
        """
        Convert all .heic images in the current directory to PNG.

        Output files are saved to ./outputimages/, which is created
        if it doesn't already exist.

        Usage: convertheiftopng
        """
        pillow_heif.register_heif_opener()
        os.makedirs("outputimages", exist_ok=True)
        for f in os.listdir("."):
            if f.lower().endswith(".heic"):
                print(f"{f} is being converted...")
                img = Image.open(f)
                img.save(os.path.join("outputimages", f.lower().replace(".heic", ".png")), "PNG")
                print("Done.")

    def do_exit(self, arg: str) -> bool:
        """
        Exit the devtools shell.

        Usage: exit
        """
        print("Exiting...")
        return True