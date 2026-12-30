namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * Public/Secret BCPGKey which is encoded as an array of octets rather than an MPI.
 */
public abstract partial class OctetArrayBcpgKey : BcpgObject, IBcpgKey {
	private readonly byte[] key;

	internal OctetArrayBcpgKey(int length, BcpgInputStream @in) {
		if (length > PublicKeyPacket.MAX_LEN) {
			throw new System.IO.IOException("Max key length (" + PublicKeyPacket.MAX_LEN + ") exceeded (" + length + ")");
		}
		key = new byte[length];
		@in.ReadFully(key);
	}

	internal OctetArrayBcpgKey(int length, byte[] key) {
		if (key.Length != length) {
			throw new System.ArgumentException("unexpected key encoding length: expected " + length + " bytes, got " + key.Length);
		}
		this.key = new byte[length];
		JavaSystem.Arraycopy(key, 0, this.key, 0, length);
	}

	/*
	 * return the standard PGP encoding of the key.
	 *
	 * @see org.bouncycastle.bcpg.BCPGKey#getEncoded()
	 */
	public override byte[] GetEncoded() {
		try {
			return base.GetEncoded();
		}
		catch (System.IO.IOException e) {
			return null;
		}
	}

	public virtual string Format {
		get {
			return "PGP";
		}
	}

	public override void Encode(BcpgOutputStream @out) {
		@out.Write(key);
	}

	public virtual byte[] GetKey() {
		return Arrays.Clone(key);
	}
}
