namespace Org.BouncyCastle.Pqc.Crypto.Ntru;

using Org.BouncyCastle.Sharpen;

/// <summary>Class for return values of <see cref="Ntruowcpa.Decrypt"/>.</summary>
internal partial class OwcpaDecryptResult {
	internal readonly byte[] rm;

	internal readonly int fail;

	public OwcpaDecryptResult(byte[] rm, int fail) {
		this.rm = rm;
		this.fail = fail;
	}
}
