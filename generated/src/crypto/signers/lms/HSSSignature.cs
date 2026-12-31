namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IEncodable = Org.BouncyCastle.Utilities.IEncodable;
using Objects = Org.BouncyCastle.Utilities.Objects;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

public partial class HssSignature : IEncodable {
	private readonly int lMinus1;

	private readonly LmsSignedPubKey[] signedPubKey;

	private readonly LmsSignature signature;

	public HssSignature(int lMinus1, LmsSignedPubKey[] signedPubKey, LmsSignature signature) {
		this.lMinus1 = lMinus1;
		this.signedPubKey = signedPubKey;
		this.signature = signature;
	}

	/// <param name="src">byte[], InputStream or HSSSignature</param>
	/// <param name="L">The HSS depth, available from public key.</param>
	/// <returns>An HSSSignature instance.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static HssSignature GetInstance(object src, int L) {
		if (src is HssSignature) {
			return (HssSignature)src;
		}
		else if (src is System.IO.Stream and not InputStream) {
			return GetInstance(new DataInputStream(InputStream.From((System.IO.Stream)src)), L);
		}
		else if (src is DataInputStream) {
			int lminus = ((DataInputStream)src).ReadInt();
			if (lminus != L - 1) {
				throw new System.InvalidOperationException("nspk exceeded maxNspk");
			}
			LmsSignedPubKey[] signedPubKeys = new LmsSignedPubKey[lminus];
			if (lminus != 0) {
				for (int t = 0; t < signedPubKeys.Length; t++) {
					signedPubKeys[t] = new LmsSignedPubKey(LmsSignature.GetInstance(src), LmsPublicKeyParameters.GetInstance(src));
				}
			}
			LmsSignature sig = LmsSignature.GetInstance(src);
			return new HssSignature(lminus, signedPubKeys, sig);
		}
		else if (src is byte[]) {
			InputStream @in = null;
			try {
				@in = new DataInputStream(new ByteArrayInputStream((byte[])src));
				HssSignature hssSignature = GetInstance(@in, L);
				if (@in.Available() != 0) {
					throw new System.IO.IOException("unexpected data found after HSS signature");
				}
				return hssSignature;
			}
			finally {
				if (@in != null) {
					@in.Close();
				}
			}
		}
		else if (src is InputStream) {
			return GetInstance(Streams.ReadAll((InputStream)src), L);
		}
		throw new System.ArgumentException("cannot parse " + src);
	}

	public virtual int LMinus1 {
		get {
			return lMinus1;
		}
	}

	public virtual LmsSignedPubKey[] SignedPubKey {
		get {
			return signedPubKey;
		}
	}

	public virtual LmsSignature Signature {
		get {
			return signature;
		}
	}

	public override bool Equals(object o) {
		if ((object)this == (object)o) {
			return true;
		}
		if (o == null || this.GetType() != o.GetType()) {
			return false;
		}
		HssSignature that = (HssSignature)o;
		return this.lMinus1 == that.lMinus1 && Arrays.AreEqual(this.signedPubKey, that.signedPubKey) && Objects.AreEqual(this.signature, that.signature);
	}

	public override int GetHashCode() {
		int result = lMinus1;
		result = 31 * result + Arrays.HashCode(signedPubKey);
		result = 31 * result + Objects.HashCode(signature);
		return result;
	}

	public virtual byte[] GetEncoded() {
		Composer composer = Composer.Compose();
		composer.U32Str(lMinus1);
		if (signedPubKey != null) {
			foreach (LmsSignedPubKey sigPub in signedPubKey) {
				composer.Bytes(sigPub);
			}
		}
		composer.Bytes(signature);
		return composer.Build();
	}
}
