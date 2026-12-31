namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using MD5Digest = Org.BouncyCastle.Crypto.Digests.MD5Digest;
using Sha1Digest = Org.BouncyCastle.Crypto.Digests.Sha1Digest;
using Sha224Digest = Org.BouncyCastle.Crypto.Digests.Sha224Digest;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;
using Sha384Digest = Org.BouncyCastle.Crypto.Digests.Sha384Digest;
using Sha3Digest = Org.BouncyCastle.Crypto.Digests.Sha3Digest;
using Sha512Digest = Org.BouncyCastle.Crypto.Digests.Sha512Digest;
using Sha512tDigest = Org.BouncyCastle.Crypto.Digests.Sha512tDigest;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>Basic factory class for message digests.</summary>
public sealed partial class DigestFactory {
	private static readonly Map<object, object> cloneMap;

	internal partial interface ICloner {
		IDigest CreateClone(IDigest original);
	}

	internal sealed class IClonerLambda(System.Func<IDigest, IDigest> body) : ICloner {
		public IDigest CreateClone(IDigest a0) {
			return body(a0);
		}
	}

	internal sealed class ICloner_1 : DigestFactory.ICloner {
		internal ICloner_1() {
		}

		public IDigest CreateClone(IDigest original) {
			return new MD5Digest((MD5Digest)original);
		}
	}

	internal sealed class ICloner_2 : DigestFactory.ICloner {
		internal ICloner_2() {
		}

		public IDigest CreateClone(IDigest original) {
			return new Sha1Digest((Sha1Digest)original);
		}
	}

	internal sealed class ICloner_3 : DigestFactory.ICloner {
		internal ICloner_3() {
		}

		public IDigest CreateClone(IDigest original) {
			return new Sha224Digest((Sha224Digest)original);
		}
	}

	internal sealed class ICloner_4 : DigestFactory.ICloner {
		internal ICloner_4() {
		}

		public IDigest CreateClone(IDigest original) {
			return Sha256Digest.NewInstance(original);
		}
	}

	internal sealed class ICloner_5 : DigestFactory.ICloner {
		internal ICloner_5() {
		}

		public IDigest CreateClone(IDigest original) {
			return new Sha384Digest((Sha384Digest)original);
		}
	}

	internal sealed class ICloner_6 : DigestFactory.ICloner {
		internal ICloner_6() {
		}

		public IDigest CreateClone(IDigest original) {
			return new Sha512Digest((Sha512Digest)original);
		}
	}

	internal sealed class ICloner_7 : DigestFactory.ICloner {
		internal ICloner_7() {
		}

		public IDigest CreateClone(IDigest original) {
			return new Sha512tDigest((Sha512tDigest)original);
		}
	}

	internal sealed class ICloner_8 : DigestFactory.ICloner {
		internal ICloner_8() {
		}

		public IDigest CreateClone(IDigest original) {
			return new Sha512tDigest((Sha512tDigest)original);
		}
	}

	internal sealed class ICloner_9 : DigestFactory.ICloner {
		internal ICloner_9() {
		}

		public IDigest CreateClone(IDigest original) {
			return new Sha3Digest((Sha3Digest)original);
		}
	}

	internal sealed class ICloner_10 : DigestFactory.ICloner {
		internal ICloner_10() {
		}

		public IDigest CreateClone(IDigest original) {
			return new Sha3Digest((Sha3Digest)original);
		}
	}

	internal sealed class ICloner_11 : DigestFactory.ICloner {
		internal ICloner_11() {
		}

		public IDigest CreateClone(IDigest original) {
			return new Sha3Digest((Sha3Digest)original);
		}
	}

	internal sealed class ICloner_12 : DigestFactory.ICloner {
		internal ICloner_12() {
		}

		public IDigest CreateClone(IDigest original) {
			return new Sha3Digest((Sha3Digest)original);
		}
	}

	internal sealed class ICloner_13 : DigestFactory.ICloner {
		internal ICloner_13() {
		}

		public IDigest CreateClone(IDigest original) {
			return new ShakeDigest((ShakeDigest)original);
		}
	}

	internal sealed class ICloner_14 : DigestFactory.ICloner {
		internal ICloner_14() {
		}

		public IDigest CreateClone(IDigest original) {
			return new ShakeDigest((ShakeDigest)original);
		}
	}

	public static IDigest CreateMD5() {
		return new MD5Digest();
	}

	public static IDigest CreateMD5PRF() {
		return new MD5Digest();
	}

	public static IDigest CreateSHA1() {
		return new Sha1Digest();
	}

	public static IDigest CreateSHA1PRF() {
		return new Sha1Digest(CryptoServicePurpose.Prf);
	}

	public static IDigest CreateSHA224() {
		return new Sha224Digest();
	}

	public static IDigest CreateSHA224PRF() {
		return new Sha224Digest(CryptoServicePurpose.Prf);
	}

	public static IDigest CreateSHA256() {
		return Sha256Digest.NewInstance();
	}

	public static IDigest CreateSHA256PRF() {
		return new Sha256Digest(CryptoServicePurpose.Prf);
	}

	public static IDigest CreateSHA384() {
		return new Sha384Digest();
	}

	public static IDigest CreateSHA384PRF() {
		return new Sha384Digest(CryptoServicePurpose.Prf);
	}

	public static IDigest CreateSHA512() {
		return new Sha512Digest();
	}

	public static IDigest CreateSHA512PRF() {
		return new Sha512Digest(CryptoServicePurpose.Prf);
	}

	public static IDigest CreateSHA512_224() {
		return new Sha512tDigest(224);
	}

	public static IDigest CreateSHA512_224PRF() {
		return new Sha512tDigest(224, CryptoServicePurpose.Prf);
	}

	public static IDigest CreateSHA512_256() {
		return new Sha512tDigest(256);
	}

	public static IDigest CreateSHA512_256PRF() {
		return new Sha512tDigest(256, CryptoServicePurpose.Prf);
	}

	public static IDigest CreateSHA3_224() {
		return new Sha3Digest(224);
	}

	public static IDigest CreateSHA3_224PRF() {
		return new Sha3Digest(224, CryptoServicePurpose.Prf);
	}

	public static IDigest CreateSHA3_256() {
		return new Sha3Digest(256);
	}

	public static IDigest CreateSHA3_256PRF() {
		return new Sha3Digest(256, CryptoServicePurpose.Prf);
	}

	public static IDigest CreateSHA3_384() {
		return new Sha3Digest(384);
	}

	public static IDigest CreateSHA3_384PRF() {
		return new Sha3Digest(384, CryptoServicePurpose.Prf);
	}

	public static IDigest CreateSHA3_512() {
		return new Sha3Digest(512);
	}

	public static IDigest CreateSHA3_512PRF() {
		return new Sha3Digest(512, CryptoServicePurpose.Prf);
	}

	public static IDigest CreateSHAKE128() {
		return new ShakeDigest(128);
	}

	public static IDigest CreateSHAKE256() {
		return new ShakeDigest(256);
	}

	/// <summary>Return a copy of the passed in digest, including its current state.</summary>
	/// <param name="hashAlg">the digest to copy.</param>
	/// <returns>an independent copy of hashAlg.</returns>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if hashAlg is not one of the digests this factory creates.
	/// </remarks>
	public static IDigest CloneDigest(IDigest hashAlg) {
		DigestFactory.ICloner cloner = (DigestFactory.ICloner)cloneMap.Get(hashAlg.AlgorithmName);
		if (cloner == null) {
			throw new System.ArgumentException("unable to clone digest: " + hashAlg.AlgorithmName);
		}
		return cloner.CreateClone(hashAlg);
	}

	static DigestFactory() {
		cloneMap = new HashMap<object, object>();
		{
			cloneMap.Put(CreateMD5().AlgorithmName, new ICloner_1());
			cloneMap.Put(CreateSHA1().AlgorithmName, new ICloner_2());
			cloneMap.Put(CreateSHA224().AlgorithmName, new ICloner_3());
			cloneMap.Put(CreateSHA256().AlgorithmName, new ICloner_4());
			cloneMap.Put(CreateSHA384().AlgorithmName, new ICloner_5());
			cloneMap.Put(CreateSHA512().AlgorithmName, new ICloner_6());
			cloneMap.Put(CreateSHA512_224().AlgorithmName, new ICloner_7());
			cloneMap.Put(CreateSHA512_256().AlgorithmName, new ICloner_8());
			cloneMap.Put(CreateSHA3_224().AlgorithmName, new ICloner_9());
			cloneMap.Put(CreateSHA3_256().AlgorithmName, new ICloner_10());
			cloneMap.Put(CreateSHA3_384().AlgorithmName, new ICloner_11());
			cloneMap.Put(CreateSHA3_512().AlgorithmName, new ICloner_12());
			cloneMap.Put(CreateSHAKE128().AlgorithmName, new ICloner_13());
			cloneMap.Put(CreateSHAKE256().AlgorithmName, new ICloner_14());
		}
	}
}
