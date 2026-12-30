namespace Org.BouncyCastle.Crypto.Parameters;

using Sharpen;
using ILmsContextBasedVerifier = Org.BouncyCastle.Crypto.Signers.ILmsContextBasedVerifier;
using LmsContext = Org.BouncyCastle.Crypto.Signers.Lms.LmsContext;
using LmsEngine = Org.BouncyCastle.Crypto.Signers.Lms.LmsEngine;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

public partial class HssPublicKeyParameters : LmsKeyParameters, ILmsContextBasedVerifier {
	private readonly int l;

	private readonly LmsPublicKeyParameters lmsPublicKey;

	public HssPublicKeyParameters(int l, LmsPublicKeyParameters lmsPublicKey) : base(false) {
		if (lmsPublicKey == null) {
			throw new System.ArgumentNullException(null, "lmsPublicKey");
		}
		this.l = l;
		this.lmsPublicKey = lmsPublicKey;
	}

	public static HssPublicKeyParameters GetInstance(object src) {
		if (src is HssPublicKeyParameters) {
			return (HssPublicKeyParameters)src;
		}
		else if (src is DataInputStream) {
			int L = ((DataInputStream)src).ReadInt();
			if (L < 1 || L > 8) {
				throw new System.IO.IOException("L value of HSS public key out of range: " + L);
			}
			LmsPublicKeyParameters lmsPublicKey = LmsPublicKeyParameters.GetInstance(src);
			return new HssPublicKeyParameters(L, lmsPublicKey);
		}
		else if (src is byte[]) {
			InputStream @in = null;
			try {
				@in = new DataInputStream(new ByteArrayInputStream((byte[])src));
				HssPublicKeyParameters pKey = GetInstance(@in);
				// RFC 8554, Section 5.3 / 6.1: nothing may follow the public key.
				if (@in.Available() != 0) {
					throw new System.IO.IOException("unexpected data found after HSS public key");
				}
				return pKey;
			}
			finally {
				if (@in != null) {
					@in.Close();
				}
			}
		}
		else if (src is InputStream) {
			return GetInstance(Streams.ReadAll((InputStream)src));
		}
		throw new System.ArgumentException("cannot parse " + src);
	}

	public virtual int GetL() {
		return l;
	}

	public virtual LmsPublicKeyParameters GetLMSPublicKey() {
		return lmsPublicKey;
	}

	public override bool Equals(object o) {
		if ((object)this == (object)o) {
			return true;
		}
		if (o == null || this.GetType() != o.GetType()) {
			return false;
		}
		HssPublicKeyParameters publicKey = (HssPublicKeyParameters)o;
		if (l != publicKey.l) {
			return false;
		}
		return lmsPublicKey.Equals(publicKey.lmsPublicKey);
	}

	public override int GetHashCode() {
		int result = l;
		result = 31 * result + lmsPublicKey.GetHashCode();
		return result;
	}

	public override byte[] GetEncoded() {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		LmsKeyParameters.U32str(l, bOut);
		LmsKeyParameters.Bytes(lmsPublicKey.GetEncoded(), bOut);
		return bOut.ToByteArray();
	}

	public virtual LmsContext GenerateLMSContext(byte[] sigEnc) {
		return LmsEngine.GenerateHSSVerifyContext(this, sigEnc);
	}

	public virtual bool Verify(LmsContext context) {
		return LmsEngine.VerifyHSSSignature(this, context);
	}
}
