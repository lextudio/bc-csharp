namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>LMS digest utils provides oid mapping to provider digest name.</summary>
internal partial class DigestUtil {
	public static IDigest GetDigest(LMOtsParameters otsParameters) {
		return CreateDigest(otsParameters.DigestOid, otsParameters.N);
	}

	public static IDigest GetDigest(LMSigParameters sigParameters) {
		return CreateDigest(sigParameters.DigestOid, sigParameters.M);
	}

	private static IDigest CreateDigest(DerObjectIdentifier oid, int length) {
		IDigest digest = CreateDigest(oid);
		if (INistObjectIdentifiers.IdShake256Len.Equals(oid) || digest.GetDigestSize() != length) {
			return new DigestUtil.WrapperDigest(digest, length);
		}
		return digest;
	}

	private static IDigest CreateDigest(DerObjectIdentifier oid) {
		if (oid.Equals(INistObjectIdentifiers.IdSha256)) {
			return new Sha256Digest(CryptoServicePurpose.Internal);
		}
		if (oid.Equals(INistObjectIdentifiers.IdShake256Len)) {
			return new ShakeDigest(256, CryptoServicePurpose.Internal);
		}
		throw new System.ArgumentException("unrecognized digest OID: " + oid);
	}

	internal partial class WrapperDigest : IDigest {
		internal readonly IDigest digest;

		internal readonly int length;

		internal WrapperDigest(IDigest digest, int length) {
			this.digest = digest;
			this.length = length;
		}

		public virtual string AlgorithmName {
			get {
				return digest.AlgorithmName + "/" + length * 8;
			}
		}

		public virtual int GetDigestSize() {
			return length;
		}

		public virtual void Update(byte @in) {
			digest.Update(@in);
		}

		public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
			digest.BlockUpdate(@in, inOff, len);
		}

		public virtual int DoFinal(byte[] @out, int outOff) {
			byte[] digOut = new byte[digest.GetDigestSize()];
			digest.DoFinal(digOut, 0);
			JavaSystem.Arraycopy(digOut, 0, @out, outOff, length);
			return length;
		}

		public virtual void Reset() {
			digest.Reset();
		}
	}
}
