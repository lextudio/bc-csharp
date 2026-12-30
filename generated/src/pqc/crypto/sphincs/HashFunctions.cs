namespace Org.BouncyCastle.Pqc.Crypto.Sphincs;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using Strings = Org.BouncyCastle.Utilities.Strings;

internal partial class HashFunctions {
	private static readonly byte[] hashc = Strings.ToByteArray("expand 32-byte to 64-byte state!");

	private readonly IDigest dig256;

	private readonly IDigest dig512;

	private readonly Permute perm = new Permute();

	// for key pair generation where message hash not required
	internal HashFunctions(IDigest dig256) : this(dig256, null) {
	}

	internal HashFunctions(IDigest dig256, IDigest dig512) {
		this.dig256 = dig256;
		this.dig512 = dig512;
	}

	internal virtual int Varlen_hash(byte[] @out, int outOff, byte[] @in, int inLen) {
		dig256.BlockUpdate(@in, 0, inLen);
		dig256.DoFinal(@out, outOff);
		return 0;
	}

	internal virtual IDigest GetMessageHash() {
		return dig512;
	}

	internal virtual int Hash_2n_n(byte[] @out, int outOff, byte[] @in, int inOff) {
		byte[] x = new byte[64];
		int i;
		for (i = 0; i < 32; i++) {
			x[i] = @in[inOff + i];
			x[i + 32] = hashc[i];
		}
		perm.Chacha_permute(x, x);
		for (i = 0; i < 32; i++) {
			x[i] = (byte)((sbyte)x[i] ^ (sbyte)@in[inOff + i + 32]);
		}
		perm.Chacha_permute(x, x);
		for (i = 0; i < 32; i++) {
			@out[outOff + i] = x[i];
		}
		return 0;
	}

	internal virtual int Hash_2n_n_mask(byte[] @out, int outOff, byte[] @in, int inOff, byte[] mask, int maskOff) {
		byte[] buf = new byte[2 * Sphincs256Config.HASH_BYTES];
		int i;
		for (i = 0; i < 2 * Sphincs256Config.HASH_BYTES; i++) {
			buf[i] = (byte)((sbyte)@in[inOff + i] ^ (sbyte)mask[maskOff + i]);
		}
		int rv = Hash_2n_n(@out, outOff, buf, 0);
		return rv;
	}

	internal virtual int Hash_n_n(byte[] @out, int outOff, byte[] @in, int inOff) {
		byte[] x = new byte[64];
		int i;
		for (i = 0; i < 32; i++) {
			x[i] = @in[inOff + i];
			x[i + 32] = hashc[i];
		}
		perm.Chacha_permute(x, x);
		for (i = 0; i < 32; i++) {
			@out[outOff + i] = x[i];
		}
		return 0;
	}

	internal virtual int Hash_n_n_mask(byte[] @out, int outOff, byte[] @in, int inOff, byte[] mask, int maskOff) {
		byte[] buf = new byte[Sphincs256Config.HASH_BYTES];
		int i;
		for (i = 0; i < Sphincs256Config.HASH_BYTES; i++) {
			buf[i] = (byte)((sbyte)@in[inOff + i] ^ (sbyte)mask[maskOff + i]);
		}
		return Hash_n_n(@out, outOff, buf, 0);
	}
}
