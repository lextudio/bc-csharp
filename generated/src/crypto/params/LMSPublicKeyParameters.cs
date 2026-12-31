namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

public partial class LmsPublicKeyParameters : LmsKeyParameters, ILmsContextBasedVerifier {
	private readonly global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsParameters lmsParameters;

	private readonly byte[] I;

	private readonly byte[] T1;

	public LmsPublicKeyParameters(LMSigParameters parameterSet, LMOtsParameters lmOtsType, byte[] T1, byte[] I) : this(global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsParameters.Create(parameterSet, lmOtsType), Arrays.Clone(T1), Arrays.Clone(I)) {
	}

	/// <summary>Takes ownership of T1 and I: the caller must not modify them afterwards.</summary>
	internal LmsPublicKeyParameters(global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsParameters lmsParameters, byte[] T1, byte[] I) : base(false) {
		this.lmsParameters = lmsParameters;
		this.T1 = T1;
		this.I = I;
	}

	public static LmsPublicKeyParameters GetInstance(object src) {
		if (src is LmsPublicKeyParameters) {
			return (LmsPublicKeyParameters)src;
		}
		else if (src is System.IO.Stream and not InputStream) {
			return GetInstance(new DataInputStream(InputStream.From((System.IO.Stream)src)));
		}
		else if (src is DataInputStream) {
			int pubType = ((DataInputStream)src).ReadInt();
			LMSigParameters sigParameters = LMSigParameters.GetParametersForType(pubType);
			if (sigParameters == null) {
				throw new System.IO.IOException("unknown LMS type code: " + pubType);
			}
			int otsType = ((DataInputStream)src).ReadInt();
			LMOtsParameters ostTypeCode = LMOtsParameters.GetParametersForType(otsType);
			if (ostTypeCode == null) {
				throw new System.IO.IOException("unknown LM-OTS type code: " + otsType);
			}
			byte[] I = new byte[16];
			((DataInputStream)src).ReadFully(I);
			byte[] T1 = new byte[sigParameters.M];
			((DataInputStream)src).ReadFully(T1);
			return new LmsPublicKeyParameters(global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsParameters.Create(sigParameters, ostTypeCode), T1, I);
		}
		else if (src is byte[]) {
			InputStream @in = null;
			try {
				@in = new DataInputStream(new ByteArrayInputStream((byte[])src));
				LmsPublicKeyParameters pKey = GetInstance(@in);
				// RFC 8554, Section 5.3: the public key is exactly 24 + m bytes long.
				if (@in.Available() != 0) {
					throw new System.IO.IOException("unexpected data found after LMS public key");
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

	public override byte[] GetEncoded() {
		return this.ToByteArray();
	}

	public virtual LMSigParameters SigParameters {
		get {
			return lmsParameters.LMSigParam;
		}
	}

	public virtual LMOtsParameters OtsParameters {
		get {
			return lmsParameters.LMOTSParam;
		}
	}

	public virtual global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsParameters LmsParameters {
		get {
			return lmsParameters;
		}
	}

	public virtual byte[] GetT1() {
		return Arrays.Clone(T1);
	}

	public virtual byte[] GetI() {
		return Arrays.Clone(I);
	}

	internal virtual byte[] RefI() {
		return I;
	}

	public override bool Equals(object o) {
		if ((object)this == (object)o) {
			return true;
		}
		if (o == null || this.GetType() != o.GetType()) {
			return false;
		}
		LmsPublicKeyParameters publicKey = (LmsPublicKeyParameters)o;
		if (!lmsParameters.Equals(publicKey.lmsParameters)) {
			return false;
		}
		if (!Arrays.AreEqual(I, publicKey.I)) {
			return false;
		}
		return Arrays.AreEqual(T1, publicKey.T1);
	}

	public override int GetHashCode() {
		int result = lmsParameters.GetHashCode();
		result = 31 * result + Arrays.HashCode(I);
		result = 31 * result + Arrays.HashCode(T1);
		return result;
	}

	/// <summary>The RFC 8554 sec. 5.3 encoding: u32str(type) || u32str(otstype) || I || T[1].</summary>
	internal virtual byte[] ToByteArray() {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		LmsKeyParameters.U32str(SigParameters.GetType(), bOut);
		LmsKeyParameters.U32str(OtsParameters.GetType(), bOut);
		LmsKeyParameters.Bytes(I, bOut);
		LmsKeyParameters.Bytes(T1, bOut);
		return bOut.ToByteArray();
	}

	/// <summary>
	/// The context a message is absorbed into before verifying an encoded LMS signature against this
	/// key. Consumed by <see cref="LmsPublicKeyParameters.Verify"/>.
	/// </summary>
	/// <remarks>Throws <c>IllegalStateException</c> if the signature does not decode.</remarks>
	public virtual LmsContext GenerateLmsContext(byte[] signature) {
		try {
			return LmsEngine.GenerateVerifyContext(this, LmsSignature.GetInstance(signature));
		}
		catch (System.IO.IOException e) {
			throw Exceptions.IllegalStateException("cannot parse signature", e);
		}
	}

	public virtual bool Verify(LmsContext context) {
		return LmsEngine.VerifySignature(this, context);
	}
}
