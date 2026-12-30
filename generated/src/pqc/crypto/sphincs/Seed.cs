namespace Org.BouncyCastle.Pqc.Crypto.Sphincs;

using Org.BouncyCastle.Sharpen;
using ChaChaEngine = Org.BouncyCastle.Crypto.Engines.ChaChaEngine;
using IStreamCipher = Org.BouncyCastle.Crypto.IStreamCipher;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

internal partial class Seed {
	internal static void Get_seed(HashFunctions hs, byte[] seed, int seedOff, byte[] sk, Tree.leafaddr a) {
		byte[] buffer = new byte[Sphincs256Config.SEED_BYTES + 8];
		long t;
		int i;
		for (i = 0; i < Sphincs256Config.SEED_BYTES; i++) {
			buffer[i] = sk[i];
		}
		//4 bits to encode level
		t = a.level;
		//55 bits to encode subtree
		t |= a.subtree << 4;
		//5 bits to encode leaf
		t |= a.subleaf << 59;
		Pack.LongToLittleEndian(t, buffer, Sphincs256Config.SEED_BYTES);
		hs.Varlen_hash(seed, seedOff, buffer, buffer.Length);
	}

	internal static void Prg(byte[] r, int rOff, long rlen, byte[] key, int keyOff) {
		byte[] nonce = new byte[8];
		IStreamCipher cipher = new ChaChaEngine(12);
		cipher.Init(true, new ParametersWithIV(new KeyParameter(key, keyOff, 32), nonce));
		cipher.ProcessBytes(r, rOff, (int)rlen, r, rOff);
		//crypto_stream_chacha12(r, rlen, nonce, key);
	}
}
