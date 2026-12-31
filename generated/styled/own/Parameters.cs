// The parameter sets of the lattice and hash based algorithms as the C# library shows them
using System;
using System.Collections.Generic;
using System.Linq;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;

namespace Org.BouncyCastle.Crypto.Parameters {
	public partial class MLDsaParameters {
		static class Known {
			internal static readonly (MLDsaParameters parameters, MLDsaParameterSet set, DerObjectIdentifier oid, DerObjectIdentifier hash)[] All = [
				(ml_dsa_44, MLDsaParameterSet.ml_dsa_44, INistObjectIdentifiers.id_ml_dsa_44, null),
				(ml_dsa_65, MLDsaParameterSet.ml_dsa_65, INistObjectIdentifiers.id_ml_dsa_65, null),
				(ml_dsa_87, MLDsaParameterSet.ml_dsa_87, INistObjectIdentifiers.id_ml_dsa_87, null),
				(ml_dsa_44_with_sha512, MLDsaParameterSet.ml_dsa_44, INistObjectIdentifiers.id_hash_ml_dsa_44_with_sha512, INistObjectIdentifiers.IdSha512),
				(ml_dsa_65_with_sha512, MLDsaParameterSet.ml_dsa_65, INistObjectIdentifiers.id_hash_ml_dsa_65_with_sha512, INistObjectIdentifiers.IdSha512),
				(ml_dsa_87_with_sha512, MLDsaParameterSet.ml_dsa_87, INistObjectIdentifiers.id_hash_ml_dsa_87_with_sha512, INistObjectIdentifiers.IdSha512)];
			internal static readonly IDictionary<string, MLDsaParameters> ByName = All.ToDictionary(k => k.parameters.Name, k => k.parameters);
			internal static readonly IDictionary<DerObjectIdentifier, MLDsaParameters> ByOid = All.ToDictionary(k => k.oid, k => k.parameters);
		}
		internal static IDictionary<string, MLDsaParameters> ByName => Known.ByName;
		internal static IDictionary<DerObjectIdentifier, MLDsaParameters> ByOid => Known.ByOid;
		internal DerObjectIdentifier Oid => Known.All.First(k => k.parameters == this).oid;
		internal DerObjectIdentifier PreHashOid => Known.All.First(k => k.parameters == this).hash;
		public MLDsaParameterSet ParameterSet => Known.All.First(k => k.parameters == this).set;
		public override string ToString() => Name;
	}
	public partial class MLDsaPrivateKeyParameters {
		public static MLDsaPrivateKeyParameters FromEncoding(MLDsaParameters parameters, byte[] encoding) => encoding.Length == parameters.ParameterSet.PrivateKeyLength ? new(parameters, encoding) : throw new ArgumentException("invalid encoding", nameof(encoding));
		public static MLDsaPrivateKeyParameters FromSeed(MLDsaParameters parameters, byte[] seed) => FromSeed(parameters, seed, Format.SeedOnly);
		public static MLDsaPrivateKeyParameters FromSeed(MLDsaParameters parameters, byte[] seed, Format preferredFormat) => seed.Length == parameters.ParameterSet.SeedLength ? new MLDsaPrivateKeyParameters(parameters, seed).WithPreferredFormat(preferredFormat) : throw new ArgumentException("invalid seed", nameof(seed));
		internal static MLDsaPrivateKeyParameters FromSeed(MLDsaParameters parameters, byte[] buf, int off, Format preferredFormat) => FromSeed(parameters, global::Org.BouncyCastle.Utilities.Arrays.CopyOfRange(buf, off, off + parameters.ParameterSet.SeedLength), preferredFormat);
	}
	public partial class MLDsaPublicKeyParameters {
		public static MLDsaPublicKeyParameters FromEncoding(MLDsaParameters parameters, byte[] encoding) => encoding.Length == parameters.ParameterSet.PublicKeyLength ? new(parameters, encoding) : throw new ArgumentException("invalid encoding", nameof(encoding));
	}
	public partial class MLKemParameters {
		static class Known {
			internal static readonly (MLKemParameters parameters, MLKemParameterSet set, DerObjectIdentifier oid)[] All = [
				(ml_kem_512, MLKemParameterSet.ml_kem_512, INistObjectIdentifiers.id_alg_ml_kem_512),
				(ml_kem_768, MLKemParameterSet.ml_kem_768, INistObjectIdentifiers.id_alg_ml_kem_768),
				(ml_kem_1024, MLKemParameterSet.ml_kem_1024, INistObjectIdentifiers.id_alg_ml_kem_1024)];
			internal static readonly IDictionary<string, MLKemParameters> ByName = All.ToDictionary(k => k.parameters.Name, k => k.parameters);
			internal static readonly IDictionary<DerObjectIdentifier, MLKemParameters> ByOid = All.ToDictionary(k => k.oid, k => k.parameters);
		}
		internal static IDictionary<string, MLKemParameters> ByName => Known.ByName;
		internal static IDictionary<DerObjectIdentifier, MLKemParameters> ByOid => Known.ByOid;
		internal DerObjectIdentifier Oid => Known.All.First(k => k.parameters == this).oid;
		public MLKemParameterSet ParameterSet => Known.All.First(k => k.parameters == this).set;
		public override string ToString() => Name;
	}
	public partial class MLKemPrivateKeyParameters {
		// The constructor also takes a seed, which has 64 bytes, and refuses all other wrong lengths and hashes.
		public static MLKemPrivateKeyParameters FromEncoding(MLKemParameters parameters, byte[] encoding) => encoding.Length != 64 ? new(parameters, encoding) : throw new ArgumentException("Invalid length", nameof(encoding));
		public static MLKemPrivateKeyParameters FromSeed(MLKemParameters parameters, byte[] seed) => FromSeed(parameters, seed, Format.SeedOnly);
		public static MLKemPrivateKeyParameters FromSeed(MLKemParameters parameters, byte[] seed, Format preferredFormat) => seed.Length == 64 ? new MLKemPrivateKeyParameters(parameters, seed).WithPreferredFormat(preferredFormat) : throw new ArgumentException("Invalid length", nameof(seed));
		internal byte[] Encoding => GetEncoded();
		internal byte[] Seed => GetSeed();
	}
	public partial class MLKemPublicKeyParameters {
		public static MLKemPublicKeyParameters FromEncoding(MLKemParameters parameters, byte[] encoding) => new(parameters, encoding);
		internal byte[] Encoding => GetEncoded();
	}
	public partial class SlhDsaParameters {
		static class Known {
			internal static readonly (SlhDsaParameters parameters, SlhDsaParameterSet set, DerObjectIdentifier oid, DerObjectIdentifier hash)[] All = [
				(slh_dsa_sha2_128s, SlhDsaParameterSet.slh_dsa_sha2_128s, INistObjectIdentifiers.id_slh_dsa_sha2_128s, null),
				(slh_dsa_shake_128s, SlhDsaParameterSet.slh_dsa_shake_128s, INistObjectIdentifiers.id_slh_dsa_shake_128s, null),
				(slh_dsa_sha2_128f, SlhDsaParameterSet.slh_dsa_sha2_128f, INistObjectIdentifiers.id_slh_dsa_sha2_128f, null),
				(slh_dsa_shake_128f, SlhDsaParameterSet.slh_dsa_shake_128f, INistObjectIdentifiers.id_slh_dsa_shake_128f, null),
				(slh_dsa_sha2_192s, SlhDsaParameterSet.slh_dsa_sha2_192s, INistObjectIdentifiers.id_slh_dsa_sha2_192s, null),
				(slh_dsa_shake_192s, SlhDsaParameterSet.slh_dsa_shake_192s, INistObjectIdentifiers.id_slh_dsa_shake_192s, null),
				(slh_dsa_sha2_192f, SlhDsaParameterSet.slh_dsa_sha2_192f, INistObjectIdentifiers.id_slh_dsa_sha2_192f, null),
				(slh_dsa_shake_192f, SlhDsaParameterSet.slh_dsa_shake_192f, INistObjectIdentifiers.id_slh_dsa_shake_192f, null),
				(slh_dsa_sha2_256s, SlhDsaParameterSet.slh_dsa_sha2_256s, INistObjectIdentifiers.id_slh_dsa_sha2_256s, null),
				(slh_dsa_shake_256s, SlhDsaParameterSet.slh_dsa_shake_256s, INistObjectIdentifiers.id_slh_dsa_shake_256s, null),
				(slh_dsa_sha2_256f, SlhDsaParameterSet.slh_dsa_sha2_256f, INistObjectIdentifiers.id_slh_dsa_sha2_256f, null),
				(slh_dsa_shake_256f, SlhDsaParameterSet.slh_dsa_shake_256f, INistObjectIdentifiers.id_slh_dsa_shake_256f, null),
				(slh_dsa_sha2_128s_with_sha256, SlhDsaParameterSet.slh_dsa_sha2_128s, INistObjectIdentifiers.id_hash_slh_dsa_sha2_128s_with_sha256, INistObjectIdentifiers.IdSha256),
				(slh_dsa_shake_128s_with_shake128, SlhDsaParameterSet.slh_dsa_shake_128s, INistObjectIdentifiers.id_hash_slh_dsa_shake_128s_with_shake128, INistObjectIdentifiers.IdShake128),
				(slh_dsa_sha2_128f_with_sha256, SlhDsaParameterSet.slh_dsa_sha2_128f, INistObjectIdentifiers.id_hash_slh_dsa_sha2_128f_with_sha256, INistObjectIdentifiers.IdSha256),
				(slh_dsa_shake_128f_with_shake128, SlhDsaParameterSet.slh_dsa_shake_128f, INistObjectIdentifiers.id_hash_slh_dsa_shake_128f_with_shake128, INistObjectIdentifiers.IdShake128),
				(slh_dsa_sha2_192s_with_sha512, SlhDsaParameterSet.slh_dsa_sha2_192s, INistObjectIdentifiers.id_hash_slh_dsa_sha2_192s_with_sha512, INistObjectIdentifiers.IdSha512),
				(slh_dsa_shake_192s_with_shake256, SlhDsaParameterSet.slh_dsa_shake_192s, INistObjectIdentifiers.id_hash_slh_dsa_shake_192s_with_shake256, INistObjectIdentifiers.IdShake256),
				(slh_dsa_sha2_192f_with_sha512, SlhDsaParameterSet.slh_dsa_sha2_192f, INistObjectIdentifiers.id_hash_slh_dsa_sha2_192f_with_sha512, INistObjectIdentifiers.IdSha512),
				(slh_dsa_shake_192f_with_shake256, SlhDsaParameterSet.slh_dsa_shake_192f, INistObjectIdentifiers.id_hash_slh_dsa_shake_192f_with_shake256, INistObjectIdentifiers.IdShake256),
				(slh_dsa_sha2_256s_with_sha512, SlhDsaParameterSet.slh_dsa_sha2_256s, INistObjectIdentifiers.id_hash_slh_dsa_sha2_256s_with_sha512, INistObjectIdentifiers.IdSha512),
				(slh_dsa_shake_256s_with_shake256, SlhDsaParameterSet.slh_dsa_shake_256s, INistObjectIdentifiers.id_hash_slh_dsa_shake_256s_with_shake256, INistObjectIdentifiers.IdShake256),
				(slh_dsa_sha2_256f_with_sha512, SlhDsaParameterSet.slh_dsa_sha2_256f, INistObjectIdentifiers.id_hash_slh_dsa_sha2_256f_with_sha512, INistObjectIdentifiers.IdSha512),
				(slh_dsa_shake_256f_with_shake256, SlhDsaParameterSet.slh_dsa_shake_256f, INistObjectIdentifiers.id_hash_slh_dsa_shake_256f_with_shake256, INistObjectIdentifiers.IdShake256)];
			internal static readonly IDictionary<string, SlhDsaParameters> ByName = All.ToDictionary(k => k.parameters.Name, k => k.parameters);
			internal static readonly IDictionary<DerObjectIdentifier, SlhDsaParameters> ByOid = All.ToDictionary(k => k.oid, k => k.parameters);
		}
		internal static IDictionary<string, SlhDsaParameters> ByName => Known.ByName;
		internal static IDictionary<DerObjectIdentifier, SlhDsaParameters> ByOid => Known.ByOid;
		internal DerObjectIdentifier Oid => Known.All.First(k => k.parameters == this).oid;
		internal DerObjectIdentifier PreHashOid => Known.All.First(k => k.parameters == this).hash;
		public SlhDsaParameterSet ParameterSet => Known.All.First(k => k.parameters == this).set;
		public override string ToString() => Name;
	}
	public partial class SlhDsaPrivateKeyParameters {
		public static SlhDsaPrivateKeyParameters FromEncoding(SlhDsaParameters parameters, byte[] encoding) => encoding.Length == parameters.ParameterSet.PrivateKeyLength ? new(parameters, encoding) : throw new ArgumentException("invalid encoding", nameof(encoding));
		public SlhDsaPublicKeyParameters GetPublicKey() => new(Parameters, GetPublicKeyEncoded());
	}
	public partial class SlhDsaPublicKeyParameters {
		public static SlhDsaPublicKeyParameters FromEncoding(SlhDsaParameters parameters, byte[] encoding) => encoding.Length == parameters.ParameterSet.PublicKeyLength ? new(parameters, encoding) : throw new ArgumentException("invalid encoding", nameof(encoding));
	}
}
