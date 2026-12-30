namespace Org.BouncyCastle.Pqc.Crypto.Ntru;

using Org.BouncyCastle.Sharpen;

/*
 * Class for return values of {@link NTRUOWCPA#decrypt}.
 */
internal partial class OwcpaDecryptResult {
	internal readonly byte[] rm;

	internal readonly int fail;

	public OwcpaDecryptResult(byte[] rm, int fail) {
		this.rm = rm;
		this.fail = fail;
	}
}
