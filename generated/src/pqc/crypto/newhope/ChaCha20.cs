namespace Org.BouncyCastle.Pqc.Crypto.Newhope;

using Org.BouncyCastle.Sharpen;
using ChaChaEngine = Org.BouncyCastle.Crypto.Engines.ChaChaEngine;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

internal partial class ChaCha20 {
	internal static void Process(byte[] key, byte[] nonce, byte[] buf, int off, int len) {
		ChaChaEngine e = new ChaChaEngine(20);
		e.Init(true, new ParametersWithIV(new KeyParameter(key), nonce));
		e.ProcessBytes(buf, off, len, buf, off);
	}
}
