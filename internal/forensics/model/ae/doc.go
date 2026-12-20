// Package ae is the dense autoencoder's scorer: plain Go over the exported tensors, never a GoMLX
// checkpoint, so Decode and Score link no ML library. Package aetrain trains it with GoMLX.
package ae
