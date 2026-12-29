
#!/usr/bin/env python3
# ============================================================
# DRUMP WORDLIST v2.0
# Created by: Yohan Hack
# Termux Edition
# ============================================================

import os
import sys
import csv
import json
import math
import time
import string
import itertools
from datetime import datetime

# COLORS
R = "\033[1;31m"
G = "\033[1;32m"
C = "\033[1;36m"
P = "\033[1;35m"
Y = "\033[1;33m"
W = "\033[1;37m"
GR = "\033[0;90m"
NC = "\033[0m"

VERSION = "2.0"


def clear():
    os.system("clear")


def banner():
    clear()

    print(R + r"""
    ██████╗ ██████╗ ██╗   ██╗███╗   ███╗██████╗
    ██╔══██╗██╔══██╗██║   ██║████╗ ████║██╔══██╗
    ██║  ██║██████╔╝██║   ██║██╔████╔██║██████╔╝
    ██║  ██║██╔══██╗██║   ██║██║╚██╔╝██║██╔═══╝
    ██████╔╝██║  ██║╚██████╔╝██║ ╚═╝ ██║██║
    ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚═╝     ╚═╝╚═╝
    """ + NC)

    print(C + "             [ SYNTHETIC DATA GENERATOR ]" + NC)
    print(P + f"                    VERSION {VERSION}" + NC)
    print(R + "  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" + NC)
    print(W + "             CREATED BY " + Y + "YOHAN HACK" + NC)
    print(G + "                 TERMUX EDITION" + NC)
    print(R + "  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" + NC)
    print()


def info(label, value):
    print(
        C + "  [ " + Y + "+" + C + " ] " +
        W + str(label) + " : " +
        G + str(value) + NC
    )


def pause():
    input("\nAppuyez sur Entrée pour continuer...")


def number(prompt, minimum=1, maximum=1000000):
    while True:
        try:
            value = int(input(prompt))

            if minimum <= value <= maximum:
                return value

            print(R + f"Valeur attendue : {minimum} à {maximum}" + NC)

        except ValueError:
            print(R + "Nombre invalide." + NC)


def estimate(charset_size, length):
    if charset_size <= 0:
        return 0

    return charset_size ** length


def format_size(size):
    units = ["B", "KB", "MB", "GB", "TB"]

    for unit in units:
        if size < 1024:
            return f"{size:.2f} {unit}"

        size /= 1024

    return f"{size:.2f} PB"


def configure_dataset():
    print(P + "\n[ CHARACTER SET CONFIGURATION ]" + NC)

    print("1. Majuscules")
    print("2. Minuscules")
    print("3. Chiffres")
    print("4. Symboles")
    print("5. Personnalisé")

    selected = input(C + "Sélection : " + W)

    presets = {
        "1": string.ascii_uppercase,
        "2": string.ascii_lowercase,
        "3": string.digits,
        "4": "!@#$%&*+-_",
        "5": input("Caractères personnalisés : ")
    }

    return presets.get(selected, "")


def dataset_analysis(charset):
    print(P + "\n[ DATASET ANALYSIS ]" + NC)

    info("Caractères", len(charset))
    info("Majuscules", sum(c.isupper() for c in charset))
    info("Minuscules", sum(c.islower() for c in charset))
    info("Chiffres", sum(c.isdigit() for c in charset))
    info("Symboles", sum(not c.isalnum() for c in charset))
    info("Doublons", len(charset) - len(set(charset)))


def generate_test_data(count, length, charset, output):
    """
    Génère des identifiants synthétiques uniques
    pour tester des applications et des bases de données.
    """

    import secrets

    if not charset:
        raise ValueError("Jeu de caractères vide")

    if len(set(charset)) != len(charset):
        charset = "".join(dict.fromkeys(charset))

    if len(charset) ** length < count:
        raise ValueError("Espace de combinaisons insuffisant")

    generated = 0
    started = time.time()

    with open(output, "w", encoding="utf-8") as file:

        while generated < count:

            value = "".join(
                secrets.choice(charset)
                for _ in range(length)
            )

            file.write(value + "\n")
            generated += 1

            if generated % 1000 == 0:
                elapsed = max(time.time() - started, 0.001)
                speed = generated / elapsed

                print(
                    C + f"\rGénérés : {generated}/{count} "
                    f"| Débit : {speed:.0f}/s" + NC,
                    end=""
                )

    return generated, time.time() - started


def export_json(source, destination):
    with open(source, encoding="utf-8") as file:
        values = [line.strip() for line in file]

    with open(destination, "w", encoding="utf-8") as file:
        json.dump(values, file, indent=2)


def export_csv(source, destination):
    with open(source, encoding="utf-8") as file:
        values = [line.strip() for line in file]

    with open(destination, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["synthetic_value"])

        for value in values:
            writer.writerow([value])


def inspect_file():
    filename = input("Fichier à analyser : ")

    if not os.path.isfile(filename):
        print(R + "Fichier introuvable." + NC)
        return

    count = 0
    total_length = 0
    minimum = None
    maximum = 0

    with open(filename, encoding="utf-8", errors="replace") as file:
        for line in file:
            value = line.rstrip("\r\n")

            if not value:
                continue

            count += 1
            total_length += len(value)

            minimum = len(value) if minimum is None else min(
                minimum, len(value)
            )

            maximum = max(maximum, len(value))

    print(P + "\n[ FILE REPORT ]" + NC)
    info("Nombre de lignes", count)
    info("Taille", format_size(os.path.getsize(filename)))
    info("Longueur minimale", minimum or 0)
    info("Longueur maximale", maximum)
    info("Longueur moyenne", round(total_length / count, 2) if count else 0)


def main():
    while True:
        banner()

        print("  [1] Générer des données synthétiques")
        print("  [2] Analyser un jeu de caractères")
        print("  [3] Estimer un espace de données")
        print("  [4] Exporter un fichier JSON")
        print("  [5] Exporter un fichier CSV")
        print("  [6] Analyser un fichier")
        print("  [0] Quitter")

        choice = input(C + "\nDRUMP » " + W)

        if choice == "1":
            charset = configure_dataset()

            if not charset:
                print(R + "Configuration invalide." + NC)
                pause()
                continue

            dataset_analysis(charset)

            length = number(
                "\nLongueur des données : ",
                1,
                128
            )

            quantity = number(
                "Nombre de données : ",
                1,
                1000000
            )

            filename = input(
                "Fichier de sortie [drump_data.txt] : "
            ).strip() or "drump_data.txt"

            try:
                generated, elapsed = generate_test_data(
                    quantity,
                    length,
                    charset,
                    filename
                )

                print(G + "\n\nGENERATION COMPLETE" + NC)

                info("Résultats", generated)
                info("Durée", f"{elapsed:.2f} secondes")
                info("Taille", format_size(os.path.getsize(filename)))
                info("Fichier", filename)

            except (ValueError, OSError) as error:
                print(R + str(error) + NC)

            pause()

        elif choice == "2":
            charset = configure_dataset()

            if charset:
                dataset_analysis(charset)

            pause()

        elif choice == "3":
            size = number("Taille du jeu de caractères : ", 1, 100000)
            length = number("Longueur : ", 1, 128)

            combinations = estimate(size, length)

            info("Combinaisons théoriques", f"{combinations:,}")
            info("Stockage approximatif", format_size(
                combinations * (length + 1)
            ))

            pause()

        elif choice == "4":
            source = input("Fichier TXT source : ")
            destination = input("Fichier JSON destination : ")

            try:
                export_json(source, destination)
                print(G + "Export JSON terminé." + NC)
            except OSError as error:
                print(R + str(error) + NC)

            pause()

        elif choice == "5":
            source = input("Fichier TXT source : ")
            destination = input("Fichier CSV destination : ")

            try:
                export_csv(source, destination)
                print(G + "Export CSV terminé." + NC)
            except OSError as error:
                print(R + str(error) + NC)

            pause()

        elif choice == "6":
            inspect_file()
            pause()

        elif choice == "0":
            print(G + "\nDRUMP WORDLIST - Fermeture." + NC)
            sys.exit(0)

        else:
            print(R + "Option inconnue." + NC)
            time.sleep(1)


if __name__ == "__main__":
    main()
