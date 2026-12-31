namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;
using IDigest = Org.BouncyCastle.Crypto.IDigest;

internal partial class Utils {
	internal static ICryptoServiceProperties GetDefaultProperties(IDigest digest, CryptoServicePurpose purpose) {
		return new Utils.DefaultProperties(digest.GetDigestSize() * 4, digest.AlgorithmName, purpose);
	}

	internal static ICryptoServiceProperties GetDefaultProperties(IDigest digest, int prfBitsOfSecurity, CryptoServicePurpose purpose) {
		return new Utils.DefaultPropertiesWithPrf(digest.GetDigestSize() * 4, prfBitsOfSecurity, digest.AlgorithmName, purpose);
	}

	// Service Definitions
	internal partial class DefaultPropertiesWithPrf : ICryptoServiceProperties {
		internal readonly int bitsOfSecurity;

		internal readonly int prfBitsOfSecurity;

		internal readonly string algorithmName;

		internal readonly CryptoServicePurpose purpose;

		internal DefaultPropertiesWithPrf(int bitsOfSecurity, int prfBitsOfSecurity, string algorithmName, CryptoServicePurpose purpose) {
			this.bitsOfSecurity = bitsOfSecurity;
			this.prfBitsOfSecurity = prfBitsOfSecurity;
			this.algorithmName = algorithmName;
			this.purpose = purpose;
		}

		public virtual int BitsOfSecurity() {
			if (purpose == CryptoServicePurpose.Prf) {
				return prfBitsOfSecurity;
			}
			return bitsOfSecurity;
		}

		public virtual string ServiceName {
			get {
				return algorithmName;
			}
		}

		public virtual CryptoServicePurpose Purpose {
			get {
				return purpose;
			}
		}

		public virtual object Params {
			get {
				return null;
			}
		}
	}

	// Service Definitions
	internal partial class DefaultProperties : ICryptoServiceProperties {
		internal readonly int bitsOfSecurity;

		internal readonly string algorithmName;

		internal readonly CryptoServicePurpose purpose;

		internal DefaultProperties(int bitsOfSecurity, string algorithmName, CryptoServicePurpose purpose) {
			this.bitsOfSecurity = bitsOfSecurity;
			this.algorithmName = algorithmName;
			this.purpose = purpose;
		}

		public virtual int BitsOfSecurity() {
			return bitsOfSecurity;
		}

		public virtual string ServiceName {
			get {
				return algorithmName;
			}
		}

		public virtual CryptoServicePurpose Purpose {
			get {
				return purpose;
			}
		}

		public virtual object Params {
			get {
				return null;
			}
		}
	}
}
