namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DHParameters = Org.BouncyCastle.Crypto.Parameters.DHParameters;
using DHValidationParameters = Org.BouncyCastle.Crypto.Parameters.DHValidationParameters;
using DsaParameters = Org.BouncyCastle.Crypto.Parameters.DsaParameters;
using DsaValidationParameters = Org.BouncyCastle.Crypto.Parameters.DsaValidationParameters;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using Properties = Org.BouncyCastle.Utilities.Properties;
using QuantumVulnerableConstraint = Org.BouncyCastle.Crypto.Constraints.QuantumVulnerableConstraint;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;

/// <summary>Basic registrar class for providing defaults for cryptography services in this module.</summary>
public sealed partial class CryptoServicesRegistrar {
	private static readonly Logger LOG;

	private static readonly ThreadLocal<Map<string, object[]>> threadProperties;

	private static readonly Map<string, object[]> globalProperties;

	private static readonly ISecureRandomProvider defaultRandomProviderImpl;

	internal sealed class ICryptoServicesConstraints_1 : ICryptoServicesConstraints {
		internal ICryptoServicesConstraints_1() {
		}

		public void Check(ICryptoServiceProperties service) {
			// anything goes.
		}
	}

	private static readonly ICryptoServicesConstraints noConstraintsImpl;

	private static readonly AtomicReference<ISecureRandomProvider> defaultSecureRandomProvider;

	private static readonly bool preconfiguredConstraints;

	private static readonly AtomicReference<ICryptoServicesConstraints> servicesConstraints;

	private CryptoServicesRegistrar() {
	}

	/// <summary>Return the default source of randomness.</summary>
	/// <value>the default SecureRandom</value>
	public static SecureRandom SecureRandom {
		get {
			defaultSecureRandomProvider.CompareAndSet(null, defaultRandomProviderImpl);
			return defaultSecureRandomProvider.Get().Get();
		}
		set {
			if (value == null) {
				defaultSecureRandomProvider.Set(defaultRandomProviderImpl);
			}
			else {
				defaultSecureRandomProvider.Set(new ISecureRandomProvider_2(value));
			}
		}
	}

	/// <summary>
	/// Return either the passed-in SecureRandom, or if it is null, then the default source of randomness.
	/// </summary>
	/// <param name="secureRandom">the SecureRandom to use if it is not null.</param>
	/// <returns>the SecureRandom parameter if it is not null, or else the default SecureRandom</returns>
	public static SecureRandom GetSecureRandom(SecureRandom secureRandom) {
		return null == secureRandom ? CryptoServicesRegistrar.SecureRandom : secureRandom;
	}

	internal sealed class ISecureRandomProvider_2 : ISecureRandomProvider {
		internal ISecureRandomProvider_2(SecureRandom val_secureRandom) {
			this.val_secureRandom = val_secureRandom;
		}

		public SecureRandom Get() {
			return val_secureRandom;
		}

		internal readonly SecureRandom val_secureRandom;
	}

	/// <summary>Set a default secure random provider to be used where none is otherwise provided.</summary>
	/// <param name="secureRandomProvider">a provider SecureRandom to use when a default SecureRandom is requested.</param>
	public static void SetSecureRandomProvider(ISecureRandomProvider secureRandomProvider) {
		defaultSecureRandomProvider.Set(secureRandomProvider);
	}

	/// <summary>
	/// Return true if a default source of randomness has been set with <see cref="CryptoServicesRegistrar.SecureRandom"/>
	/// or <see cref="CryptoServicesRegistrar.SetSecureRandomProvider"/>, false if <see cref="CryptoServicesRegistrar.SecureRandom"/> would
	/// return the library's own default.
	/// </summary>
	/// <value>true if a default SecureRandom has been specified, false otherwise.</value>
	public static bool IsSecureRandomSpecified {
		get {
			ISecureRandomProvider provider = defaultSecureRandomProvider.Get();
			return provider != null && provider != defaultRandomProviderImpl;
		}
	}

	/// <summary>Return the current algorithm/services constraints.</summary>
	/// <value>the algorithm/services constraints.</value>
	public static ICryptoServicesConstraints ServicesConstraints {
		get {
			return servicesConstraints.Get();
		}
		set {
			ICryptoServicesConstraints newConstraints = (value == null) ? noConstraintsImpl : value;
			if (preconfiguredConstraints) {
				if (Properties.IsOverrideSet(Properties.ConstraintsAllowOverride)) {
					servicesConstraints.Set(newConstraints);
				}
				else {
					LOG.Warning("attempt to override pre-configured constraints ignored");
				}
			}
			else {
				// TODO: should this only be allowed once?
				servicesConstraints.Set(newConstraints);
			}
		}
	}

	/// <summary>
	/// Check a service to make sure it meets the current constraints. A service reporting the
	/// purpose <see cref="CryptoServicePurpose.Internal"/> - a primitive that is a fixed part of another
	/// algorithm's engine - is not checked; the enclosing algorithm reports for it.
	/// </summary>
	/// <param name="cryptoService">the service to be checked.</param>
	/// <exception cref="CryptoServiceConstraintsException">if the service violates the current constraints.</exception>
	public static void CheckConstraints(ICryptoServiceProperties cryptoService) {
		if (cryptoService.Purpose == CryptoServicePurpose.Internal) {
			return;
		}
		servicesConstraints.Get().Check(cryptoService);
	}

	/// <summary>
	/// Return the default value for a particular property if one exists. The look up is done on the thread's local
	/// configuration first and then on the global configuration in no local configuration exists.
	/// </summary>
	/// <param name="property">the property to look up.</param>
	/// <typeparam name="T">the type to be returned</typeparam>
	/// <returns>null if the property is not set, the default value otherwise,</returns>
	public static T GetProperty<T>(CryptoServicesRegistrar.Property property) {
		object[] values = LookupProperty(property);
		if (values != null) {
			return (T)(object)values[0];
		}
		return default;
	}

	private static object[] LookupProperty(CryptoServicesRegistrar.Property property) {
		Map<string, object[]> properties = threadProperties.Get();
		object[] values;
		if (properties == null || !properties.ContainsKey(property.name)) {
			values = globalProperties.Get(property.name);
		}
		else {
			values = properties.Get(property.name);
		}
		return values;
	}

	/// <summary>
	/// Return an array representing the current values for a sized property such as DH_DEFAULT_PARAMS or
	/// DSA_DEFAULT_PARAMS.
	/// </summary>
	/// <param name="property">the name of the property to look up.</param>
	/// <typeparam name="T">the base type of the array to be returned.</typeparam>
	/// <returns>null if the property is not set, an array of the current values otherwise.</returns>
	public static T[] GetSizedProperty<T>(CryptoServicesRegistrar.Property property) {
		object[] values = LookupProperty(property);
		if (values == null) {
			return null;
		}
		return (T[])(object)((object[])values.Clone());
	}

	/// <summary>
	/// Return the value for a specific size for a sized property such as DH_DEFAULT_PARAMS or
	/// DSA_DEFAULT_PARAMS.
	/// </summary>
	/// <param name="property">the name of the property to look up.</param>
	/// <param name="size">the size (in bits) of the defining value in the property type.</param>
	/// <typeparam name="T">the type of the value to be returned.</typeparam>
	/// <returns>the current value for the size, null if there is no value set,</returns>
	public static T GetSizedProperty<T>(CryptoServicesRegistrar.Property property, int size) {
		object[] values = LookupProperty(property);
		if (values == null) {
			return default;
		}
		if (property.type.IsAssignableFrom(typeof(DHParameters))) {
			for (int i = 0; i != values.Length; i++) {
				DHParameters @params = (DHParameters)values[i];
				if (@params.P.BitLength() == size) {
					return (T)(object)@params;
				}
			}
		}
		else if (property.type.IsAssignableFrom(typeof(DsaParameters))) {
			for (int i = 0; i != values.Length; i++) {
				DsaParameters @params = (DsaParameters)values[i];
				if (@params.P.BitLength() == size) {
					return (T)(object)@params;
				}
			}
		}
		return default;
	}

	/// <summary>
	/// Set the value of the the passed in property on the current thread only. More than
	/// one value can be passed in for a sized property. If more than one value is provided the
	/// first value in the argument list becomes the default value.
	/// </summary>
	/// <param name="property">the name of the property to set.</param>
	/// <param name="propertyValue">the values to assign to the property.</param>
	/// <typeparam name="T">the base type of the property value.</typeparam>
	public static void SetThreadProperty<T>(CryptoServicesRegistrar.Property property, params T[] propertyValue) {
		if (!property.type.IsAssignableFrom(propertyValue[0].GetType())) {
			throw new System.ArgumentException("Bad property value passed");
		}
		LocalSetThread<T>(property, ((T[])propertyValue.Clone()));
	}

	/// <summary>
	/// Set the value of the the passed in property globally in the JVM. More than
	/// one value can be passed in for a sized property. If more than one value is provided the
	/// first value in the argument list becomes the default value.
	/// </summary>
	/// <param name="property">the name of the property to set.</param>
	/// <param name="propertyValue">the values to assign to the property.</param>
	/// <typeparam name="T">the base type of the property value.</typeparam>
	public static void SetGlobalProperty<T>(CryptoServicesRegistrar.Property property, params T[] propertyValue) {
		LocalSetGlobalProperty<T>(property, ((T[])propertyValue.Clone()));
	}

	private static void LocalSetThread<T>(CryptoServicesRegistrar.Property property, T[] propertyValue) {
		Map<string, object[]> properties = threadProperties.Get();
		if (properties == null) {
			properties = new HashMap<string, object[]>();
			threadProperties.Set(properties);
		}
		properties.Put(property.name, (object[])(object)propertyValue);
	}

	private static void LocalSetGlobalProperty<T>(CryptoServicesRegistrar.Property property, params T[] propertyValue) {
		if (!property.type.IsAssignableFrom(propertyValue[0].GetType())) {
			throw new System.ArgumentException("Bad property value passed");
		}
		// update the current thread's value as well, if it has one, to avoid mass confusion
		Map<string, object[]> properties = threadProperties.Get();
		if (properties != null && properties.ContainsKey(property.name)) {
			properties.Put(property.name, (object[])(object)propertyValue);
		}
		globalProperties.Put(property.name, (object[])(object)propertyValue);
	}

	/// <summary>Clear the global value for the passed in property.</summary>
	/// <param name="property">the property to be cleared.</param>
	/// <typeparam name="T">the base type of the property value</typeparam>
	/// <returns>an array of T if a value was previously set, null otherwise.</returns>
	public static T[] ClearGlobalProperty<T>(CryptoServicesRegistrar.Property property) {
		// clear the property for the current thread as well to avoid confusion
		LocalClearThreadProperty(property);
		return (T[])(object)globalProperties.Remove(property.name);
	}

	/// <summary>Clear the thread local value for the passed in property.</summary>
	/// <param name="property">the property to be cleared.</param>
	/// <typeparam name="T">the base type of the property value</typeparam>
	/// <returns>an array of T if a value was previously set, null otherwise.</returns>
	public static T[] ClearThreadProperty<T>(CryptoServicesRegistrar.Property property) {
		return (T[])(object)LocalClearThreadProperty(property);
	}

	private static object[] LocalClearThreadProperty(CryptoServicesRegistrar.Property property) {
		Map<string, object[]> properties = threadProperties.Get();
		if (properties == null) {
			return null;
		}
		object[] values = properties.Remove(property.name);
		// drop an emptied map so the thread is left holding nothing of ours
		if (properties.IsEmpty()) {
			threadProperties.Set(null);
		}
		return values;
	}

	private static DHParameters ToDH(DsaParameters dsaParams) {
		int pSize = dsaParams.P.BitLength();
		int m = ChooseLowerBound(pSize);
		return new DHParameters(dsaParams.P, dsaParams.G, dsaParams.Q, m, 0, null, new DHValidationParameters(dsaParams.ValidationParameters.Seed, dsaParams.ValidationParameters.Counter));
	}

	// based on lower limit of at least 2^{2 * bits_of_security}
	private static int ChooseLowerBound(int pSize) {
		int m = 160;
		if (pSize > 1024) {
			if (pSize <= 2048) {
				m = 224;
			}
			else if (pSize <= 3072) {
				m = 256;
			}
			else if (pSize <= 7680) {
				m = 384;
			}
			else {
				m = 512;
			}
		}
		return m;
	}

	private static ICryptoServicesConstraints GetDefaultConstraints() {
		string policy = Properties.GetPropertyValue(Properties.ConstraintsQuantumVulnerable);
		if (policy == null) {
			return noConstraintsImpl;
		}
		ICryptoServicesConstraints constraints;
		try {
			constraints = QuantumVulnerableConstraint.ForPolicy(policy);
		}
		catch (System.ArgumentException e) {
			// a failure here would leave the whole class unusable, so report it and carry on unconstrained
			LOG.Warning("ignoring " + Properties.ConstraintsQuantumVulnerable + ": " + e.Message);
			return noConstraintsImpl;
		}
		return (constraints == null) ? noConstraintsImpl : constraints;
	}

	/// <summary>Available properties that can be set.</summary>
	public sealed partial class Property {
		/// <summary>The parameters to be used for processing implicitlyCA X9.62 parameters</summary>
		public static readonly CryptoServicesRegistrar.Property EcImplicitlyCa = new CryptoServicesRegistrar.Property("ecImplicitlyCA", typeof(X9ECParameters));

		/// <summary>The default parameters for a particular size of Diffie-Hellman key.This is a sized property.</summary>
		public static readonly CryptoServicesRegistrar.Property DhDefaultParams = new CryptoServicesRegistrar.Property("dhDefaultParams", typeof(DHParameters));

		/// <summary>The default parameters for a particular size of DSA key. This is a sized property.</summary>
		public static readonly CryptoServicesRegistrar.Property DsaDefaultParams = new CryptoServicesRegistrar.Property("dsaDefaultParams", typeof(DsaParameters));

		internal readonly string name;

		internal readonly System.Type type;

		internal Property(string name, System.Type type) {
			this.name = name;
			this.type = type;
		}
	}

	internal partial class ThreadLocalSecureRandomProvider : ISecureRandomProvider {
		internal readonly ThreadLocal<SecureRandom> defaultRandoms = new ThreadLocal<SecureRandom>();

		public virtual SecureRandom Get() {
			if (defaultRandoms.Get() == null) {
				defaultRandoms.Set(new SecureRandom());
			}
			return defaultRandoms.Get();
		}
	}

	static CryptoServicesRegistrar() {
		LOG = Logger.GetLogger((typeof(CryptoServicesRegistrar)).GetName());
		threadProperties = new ThreadLocal<Map<string, object[]>>();
		globalProperties = Collections.SynchronizedMap<string, object[]>(new HashMap<string, object[]>());
		defaultRandomProviderImpl = new CryptoServicesRegistrar.ThreadLocalSecureRandomProvider();
		noConstraintsImpl = new ICryptoServicesConstraints_1();
		defaultSecureRandomProvider = new AtomicReference<ISecureRandomProvider>();
		servicesConstraints = new AtomicReference<ICryptoServicesConstraints>();
		{
			// default domain parameters for DSA and Diffie-Hellman
			DsaParameters def512Params = new DsaParameters(new BigInteger("fca682ce8e12caba26efccf7110e526db078b05edecbcd1eb4a208f3ae1617ae01f35b91a47e6df63413c5e12ed0899bcd132acd50d99151bdc43ee737592e17", 16), new BigInteger("962eddcc369cba8ebb260ee6b6a126d9346e38c5", 16), new BigInteger("678471b27a9cf44ee91a49c5147db1a9aaf244f05a434d6486931d2d14271b9e35030b71fd73da179069b32e2935630e1c2062354d0da20a6c416e50be794ca4", 16), new DsaValidationParameters(Hex.DecodeStrict("b869c82b35d70e1b1ff91b28e37a62ecdc34409b"), 123));
			DsaParameters def768Params = new DsaParameters(new BigInteger("e9e642599d355f37c97ffd3567120b8e25c9cd43e927b3a9670fbec5" + "d890141922d2c3b3ad2480093799869d1e846aab49fab0ad26d2ce6a" + "22219d470bce7d777d4a21fbe9c270b57f607002f3cef8393694cf45" + "ee3688c11a8c56ab127a3daf", 16), new BigInteger("9cdbd84c9f1ac2f38d0f80f42ab952e7338bf511", 16), new BigInteger("30470ad5a005fb14ce2d9dcd87e38bc7d1b1c5facbaecbe95f190aa7" + "a31d23c4dbbcbe06174544401a5b2c020965d8c2bd2171d366844577" + "1f74ba084d2029d83c1c158547f3a9f1a2715be23d51ae4d3e5a1f6a" + "7064f316933a346d3f529252", 16), new DsaValidationParameters(Hex.DecodeStrict("77d0f8c4dad15eb8c4f2f8d6726cefd96d5bb399"), 263));
			DsaParameters def1024Params = new DsaParameters(new BigInteger("fd7f53811d75122952df4a9c2eece4e7f611b7523cef4400c31e3f80" + "b6512669455d402251fb593d8d58fabfc5f5ba30f6cb9b556cd7813b" + "801d346ff26660b76b9950a5a49f9fe8047b1022c24fbba9d7feb7c6" + "1bf83b57e7c6a8a6150f04fb83f6d3c51ec3023554135a169132f675" + "f3ae2b61d72aeff22203199dd14801c7", 16), new BigInteger("9760508f15230bccb292b982a2eb840bf0581cf5", 16), new BigInteger("f7e1a085d69b3ddecbbcab5c36b857b97994afbbfa3aea82f9574c0b" + "3d0782675159578ebad4594fe67107108180b449167123e84c281613" + "b7cf09328cc8a6e13c167a8b547c8d28e0a3ae1e2bb3a675916ea37f" + "0bfa213562f1fb627a01243bcca4f1bea8519089a883dfe15ae59f06" + "928b665e807b552564014c3bfecf492a", 16), new DsaValidationParameters(Hex.DecodeStrict("8d5155894229d5e689ee01e6018a237e2cae64cd"), 92));
			DsaParameters def2048Params = new DsaParameters(new BigInteger("95475cf5d93e596c3fcd1d902add02f427f5f3c7210313bb45fb4d5b" + "b2e5fe1cbd678cd4bbdd84c9836be1f31c0777725aeb6c2fc38b85f4" + "8076fa76bcd8146cc89a6fb2f706dd719898c2083dc8d896f84062e2" + "c9c94d137b054a8d8096adb8d51952398eeca852a0af12df83e475aa" + "65d4ec0c38a9560d5661186ff98b9fc9eb60eee8b030376b236bc73b" + "e3acdbd74fd61c1d2475fa3077b8f080467881ff7e1ca56fee066d79" + "506ade51edbb5443a563927dbc4ba520086746175c8885925ebc64c6" + "147906773496990cb714ec667304e261faee33b3cbdf008e0c3fa906" + "50d97d3909c9275bf4ac86ffcb3d03e6dfc8ada5934242dd6d3bcca2" + "a406cb0b", 16), new BigInteger("f8183668ba5fc5bb06b5981e6d8b795d30b8978d43ca0ec572e37e09939a9773", 16), new BigInteger("42debb9da5b3d88cc956e08787ec3f3a09bba5f48b889a74aaf53174" + "aa0fbe7e3c5b8fcd7a53bef563b0e98560328960a9517f4014d3325f" + "c7962bf1e049370d76d1314a76137e792f3f0db859d095e4a5b93202" + "4f079ecf2ef09c797452b0770e1350782ed57ddf794979dcef23cb96" + "f183061965c4ebc93c9c71c56b925955a75f94cccf1449ac43d586d0" + "beee43251b0b2287349d68de0d144403f13e802f4146d882e057af19" + "b6f6275c6676c8fa0e3ca2713a3257fd1b27d0639f695e347d8d1cf9" + "ac819a26ca9b04cb0eb9b7b035988d15bbac65212a55239cfc7e58fa" + "e38d7250ab9991ffbc97134025fe8ce04c4399ad96569be91a546f49" + "78693c7a", 16), new DsaValidationParameters(Hex.DecodeStrict("b0b4417601b59cbc9d8ac8f935cadaec4f5fbb2f23785609ae466748d9b5a536"), 497));
			LocalSetGlobalProperty<DsaParameters>(CryptoServicesRegistrar.Property.DsaDefaultParams, def512Params, def768Params, def1024Params, def2048Params);
			LocalSetGlobalProperty<DHParameters>(CryptoServicesRegistrar.Property.DhDefaultParams, ToDH(def512Params), ToDH(def768Params), ToDH(def1024Params), ToDH(def2048Params));
			servicesConstraints.Set(GetDefaultConstraints());
			preconfiguredConstraints = (servicesConstraints.Get() != noConstraintsImpl);
		}
	}
}
