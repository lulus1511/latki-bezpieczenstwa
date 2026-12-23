# Łatki bezpieczeństwa

Wspólny workflow GitHub Actions, który codziennie sam łata podatne zależności aplikacji
(Composer i npm): robi audyt, aktualizuje tylko pliki blokad, testuje, otwiera PR, a gdy wszystko
jest bezpieczne – scala go i uruchamia wdrożenie. Człowiek dostaje zgłoszenie tylko wtedy,
gdy automat sobie nie poradzi.

Repozytorium nie zawiera kodu aplikacji ani sekretów. Sekrety (klucze do serwerów, tokeny)
zostają w repozytoriach aplikacji, a logi przebiegów – w ich zakładkach Actions.

## Jak to działa

Codziennie, w każdym repozytorium aplikacji:

1. **Wyłącznik globalny** – jeśli w gałęzi `main` tego repozytorium jest plik `PAUZA`,
   łatki nie robią nic w żadnej aplikacji.
2. **Audyt** – `composer audit` i `npm audit` dla każdego śledzonego w gicie `composer.lock`
   i `package-lock.json` (także w podkatalogach, np. `backend/` i `frontend/`).
   Paczki, którymi zajmuje się już otwarty PR (Dependabot, ręczny, wcześniejsza łatka), są pomijane.
3. **Aktualizacja** – tylko podatne paczki i to, czego wymagają, wyłącznie w zakresach wersji
   z `composer.json` / `package.json` (bez nowych wersji głównych). Zmienia się tylko plik blokady;
   paczki się nie instalują, ich skrypty się nie wykonują.
4. **Karencja** – nowa wersja paczki musi być w rejestrze co najmniej 24 h (`karencja_godzin`).
   Przejęte paczki są zwykle wykrywane i usuwane w ciągu godzin. Zbyt świeża poprawka czeka
   do kolejnego przebiegu.
5. **Kontrola** – ponowny audyt dla każdego pliku blokady osobno. Zmiany, które nic nie
   poprawiły, wprowadziły nową podatność albo wciągnęły zbyt świeżą wersję, są cofane.
6. **PR** – gałąź `security/auto-<data>`, etykieta `security-autofix`, opis z listą
   usuniętych podatności i zmienionych wersji.
7. **Testy aplikacji** – jej własny workflow testów, na commicie poprawki.
8. **Scalenie i wdrożenie** – tylko gdy wszystkie warunki są spełnione (niżej).
9. **Zgłoszenie** `latki-do-recznej` – gdy coś wymaga człowieka: podatność bez poprawki
   w dozwolonym zakresie wersji, nieudane testy poprawki albo błąd przebiegu. Zamyka się samo
   po pierwszym przebiegu bez takich problemów. Ten sam zestaw problemów nie dostaje codziennie
   nowego komentarza.

### Kiedy PR scala się sam

Wszystkie warunki naraz:

- w aplikacji jest zmienna repozytorium `LATKI_AUTOSCALANIE` = `true`,
- przebieg dotyczy gałęzi `main` (ręczny przebieg na innej gałęzi to test – bez scalenia),
- każda zmiana wersji to patch albo minor (dla wersji `0.x` zmiana `0.21` → `0.22` liczy się
  jak główna), żadna paczka nie doszła ani nie zniknęła,
- zmieniły się tylko pliki blokad,
- testy aplikacji przeszły na dokładnie tym commicie.

W pozostałych przypadkach PR czeka na ręczne scalenie. Podatności, których nie da się poprawić,
nie blokują scalenia tych, które się dało – trafiają do zgłoszenia.

## Podłączenie aplikacji

1. Skopiuj [`szablony/latki.yml`](szablony/latki.yml) do `.github/workflows/latki.yml`
   w repozytorium aplikacji i dopasuj miejsca oznaczone `DOPASUJ`:
   - `php` – wersja PHP z produkcji (`''`, gdy aplikacja nie ma Composera),
   - `node` – wersja Node.js,
   - workflow testów – musi mieć `on: workflow_call` z wejściem `ref` (commit do przetestowania)
     i robić `actions/checkout` z `ref: ${{ inputs.ref }}`,
   - `wdrozenie` – plik workflow wdrożenia z `on: workflow_dispatch` (`''` = bez wdrożenia,
     np. aplikacje mobilne), `wdrozenie_pola` – jego pola, np. `action=deploy`.
2. W ustawieniach repozytorium aplikacji:
   **Settings → Actions → General → Workflow permissions →
   „Allow GitHub Actions to create and approve pull requests”**.
3. Na początek bez auto-scalenia: przejrzyj kilka PR-ów z łatkami. Potem
   **Settings → Secrets and variables → Actions → Variables → `LATKI_AUTOSCALANIE` = `true`**.
4. Test przed scaleniem do `main` (ręczne „Run workflow” działa dopiero, gdy workflow jest
   w gałęzi domyślnej): na gałęzi z nowym plikiem dodaj tymczasowo wyzwalacz
   `push: branches: [<ta gałąź>]` i wypchnij ją. Przebieg zrobi PR do tej gałęzi – bez scalenia,
   wdrożenia i zgłoszenia. Przed scaleniem usuń tymczasowy wyzwalacz.
   Po scaleniu: **Actions → Łatki bezpieczeństwa → Run workflow** (przy wyłączonym
   `LATKI_AUTOSCALANIE` powstaje tylko PR do ręcznego przejrzenia).

Opcjonalne wejścia `poprawka.yml`: `php_rozszerzenia`, `karencja_godzin` (domyślnie 24),
`katalogi` (zamiast wykrywania, np. `composer:backend npm:frontend`).

## Wyłącznik globalny

- **Wstrzymanie wszystkich aplikacji:** utwórz w gałęzi `main` tego repozytorium plik `PAUZA`
  (dowolna treść, np. powód i data). Działa od następnego przebiegu w każdej aplikacji.
- **Wznowienie:** usuń plik `PAUZA`.
- Gdy nie da się sprawdzić wyłącznika (np. awaria API GitHuba), łatki też się wstrzymują.
- Jedna aplikacja: wyłącz jej workflow „Łatki bezpieczeństwa” w zakładce Actions albo
  ustaw `LATKI_AUTOSCALANIE` = `false` (PR-y dalej powstają, ale nie scalają się same).

## Wersje

Aplikacje używają tagu `v1` (`...poprawka.yml@v1`, `...wynik.yml@v1`, wejście `wersja: v1`).
Zmiana w `main` nie trafia do aplikacji, dopóki tag `v1` nie zostanie przesunięty na nowy commit.
Zmiana niezgodna wstecz = nowy tag `v2` i aktualizacja aplikacji.

Ten workflow może pisać do repozytoriów aplikacji i uruchamiać ich wdrożenia, dlatego:

- konto właściciela musi mieć włączone 2FA,
- gałąź `main` i tagi `v*` warto chronić regułami (Settings → Rules),
- akcje firm trzecich są przypięte do pełnych SHA commitów.

## Rozwój

```sh
node --test                                   # testy części obliczeniowej
node skrypty/latki.mjs przygotuj /tmp/latki   # przebieg na sucho w katalogu aplikacji (wymaga composer/npm)
```

Lokalnie, bez `gh`, lista otwartych PR-ów jest pusta, a wyniki są wypisywane na ekran.
