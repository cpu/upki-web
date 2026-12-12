import { bytes, dl, fill, h, statusPlate, tiles, time } from "./format.js";

/** The intermediate dataset has its own manifest, setup instructions and inspection tools. */
export class IntermediatePage {
  constructor(mirror) {
    this.mirror = mirror;
  }

  async show() {
    let manifest;
    try {
      manifest = await this.mirror.loadManifest();
      if (!manifest) throw new Error("This mirror does not publish an intermediate manifest.");
    } catch (error) {
      fill("intermediate-status", statusPlate("failed"), h("p", { role: "alert" }, error.message));
      return;
    }
    this.status(manifest);
    this.bundles(manifest.files);
  }

  status(manifest) {
    const age = Date.now() - manifest.generated_at_ms;
    const total = manifest.files.reduce((n, f) => n + f.size, 0);
    fill(
      "intermediate-status",
      statusPlate(age <= manifest.sync_interval_ms ? "synced" : "lapsed", age),
      tiles([["PEM bundles", manifest.files.length, bytes(total) + " total"]]),
      dl([
        [
          "Manifest",
          [
            h("a", { href: new URL("manifest.json", this.mirror.base) }, "manifest.json"),
            ", written ",
            time(manifest.generated_at_ms),
          ],
        ],
      ]),
    );
  }

  bundles(files) {
    fill(
      "intermediate-bundles",
      h(
        "ul",
        { class: "pem-bundles" },
        files.map((file) =>
          h(
            "li",
            {},
            h("a", { href: new URL(file.filename, this.mirror.base) }, file.filename),
            " ",
            h("small", {}, bytes(file.size)),
          ),
        ),
      ),
    );
  }
}
