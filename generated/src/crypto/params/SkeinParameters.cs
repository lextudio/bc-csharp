namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using Integers = Org.BouncyCastle.Utilities.Integers;
using SkeinDigest = Org.BouncyCastle.Crypto.Digests.SkeinDigest;
using SkeinEngine = Org.BouncyCastle.Crypto.Digests.SkeinEngine;
using SkeinMac = Org.BouncyCastle.Crypto.Macs.SkeinMac;

/// <summary>
/// Parameters for the Skein hash function - a series of byte[] strings identified by integer tags.
/// </summary>
/// <seealso cref="SkeinEngine"/>
/// <seealso cref="SkeinDigest"/>
/// <seealso cref="SkeinMac"/>
/// <remarks>
/// <para>
/// Parameterised Skein can be used for:
/// </para><list type="bullet">
/// <item><description>MAC generation, by providing a <see cref="SkeinParameters.Builder.SetKey">key</see>.</description></item>
/// <item><description>Randomised hashing, by providing a <see cref="SkeinParameters.Builder.SetNonce">nonce</see>.</description></item>
/// <item><description>A hash function for digital signatures, associating a
/// <see cref="SkeinParameters.Builder.SetPublicKey">public key</see> with the message digest.</description></item>
/// <item><description>A key derivation function, by providing a
/// <see cref="SkeinParameters.Builder.SetKeyIdentifier">key identifier</see>.</description></item>
/// <item><description>Personalised hashing, by providing a
/// <see cref="SkeinParameters.Builder.SetPersonalisation">recommended format</see> or
/// <see cref="SkeinParameters.Builder.SetPersonalisation">arbitrary</see> personalisation string.</description></item>
/// </list>
/// </remarks>
public partial class SkeinParameters : ICipherParameters {
	/// <summary>
	/// The parameter type for a secret key, supporting MAC or KDF functions: <c>#PARAM_TYPE_KEY</c>.
	/// </summary>
	public const int ParamTypeKey = 0;

	/// <summary>The parameter type for the Skein configuration block: <c>#PARAM_TYPE_CONFIG</c>.</summary>
	public const int ParamTypeConfig = 4;

	/// <summary>The parameter type for a personalisation string: <c>#PARAM_TYPE_PERSONALISATION</c>.</summary>
	public const int ParamTypePersonalisation = 8;

	/// <summary>The parameter type for a public key: <c>#PARAM_TYPE_PUBLIC_KEY</c>.</summary>
	public const int ParamTypePublicKey = 12;

	/// <summary>The parameter type for a key identifier string: <c>#PARAM_TYPE_KEY_IDENTIFIER</c>.</summary>
	public const int ParamTypeKeyIdentifier = 16;

	/// <summary>The parameter type for a nonce: <c>#PARAM_TYPE_NONCE</c>.</summary>
	public const int ParamTypeNonce = 20;

	/// <summary>The parameter type for the message: <c>#PARAM_TYPE_MESSAGE</c>.</summary>
	public const int ParamTypeMessage = 48;

	/// <summary>The parameter type for the output transformation: <c>#PARAM_TYPE_OUTPUT</c>.</summary>
	public const int ParamTypeOutput = 63;

	private Hashtable<object, object> parameters;

	public SkeinParameters() : this(new Hashtable<object, object>()) {
	}

	private SkeinParameters(Hashtable<object, object> parameters) {
		this.parameters = parameters;
	}

	/// <summary>Obtains a map of type (Integer) to value (byte[]) for the parameters tracked in this object.</summary>
	public virtual System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> Parameters {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(parameters);
		}
	}

	/// <summary>
	/// Obtains the value of the <see cref="SkeinParameters.ParamTypeKey">key parameter</see>, or <c>null</c> if not
	/// set.
	/// </summary>
	public virtual byte[] Key {
		get {
			return (byte[])parameters.Get(Integers.ValueOf(ParamTypeKey));
		}
	}

	/// <summary>
	/// Obtains the value of the <see cref="SkeinParameters.ParamTypePersonalisation">personalisation parameter</see>, or
	/// <c>null</c> if not set.
	/// </summary>
	public virtual byte[] Personalisation {
		get {
			return (byte[])parameters.Get(Integers.ValueOf(ParamTypePersonalisation));
		}
	}

	/// <summary>
	/// Obtains the value of the <see cref="SkeinParameters.ParamTypePublicKey">public key parameter</see>, or
	/// <c>null</c> if not set.
	/// </summary>
	public virtual byte[] PublicKey {
		get {
			return (byte[])parameters.Get(Integers.ValueOf(ParamTypePublicKey));
		}
	}

	/// <summary>
	/// Obtains the value of the <see cref="SkeinParameters.ParamTypeKeyIdentifier">key identifier parameter</see>, or
	/// <c>null</c> if not set.
	/// </summary>
	public virtual byte[] KeyIdentifier {
		get {
			return (byte[])parameters.Get(Integers.ValueOf(ParamTypeKeyIdentifier));
		}
	}

	/// <summary>
	/// Obtains the value of the <see cref="SkeinParameters.ParamTypeNonce">nonce parameter</see>, or <c>null</c> if
	/// not set.
	/// </summary>
	public virtual byte[] Nonce {
		get {
			return (byte[])parameters.Get(Integers.ValueOf(ParamTypeNonce));
		}
	}

	/// <summary>A builder for <see cref="SkeinParameters"/>.</summary>
	public partial class Builder {
		internal Hashtable<object, object> parameters = new Hashtable<object, object>();

		public Builder() {
		}

		public Builder(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> paramsMap) {
			Hashtable<object, object> paramsMap_ = Org.BouncyCastle.Sharpen.NetCollections.From(paramsMap, (Hashtable<object, object>)null);
			Enumeration<object> keys = paramsMap_.Keys();
			while (keys.HasMoreElements()) {
				int? key = (int?)keys.NextElement();
				parameters.Put(key, paramsMap_.Get(key));
			}
		}

		public Builder(SkeinParameters @params) {
			Enumeration<object> keys = @params.parameters.Keys();
			while (keys.HasMoreElements()) {
				int? key = (int?)keys.NextElement();
				parameters.Put(key, @params.parameters.Get(key));
			}
		}

		/// <summary>
		/// Sets a parameters to apply to the Skein hash function.
		/// Parameter types must be in the range 0,5..62, and cannot use the value <see cref="SkeinParameters.ParamTypeMessage"/> (reserved for message body).
		/// </summary>
		/// <param name="type">the type of the parameter, in the range 5..62.</param>
		/// <param name="value">the byte sequence of the parameter.</param>
		/// <returns>the current builder instance.</returns>
		/// <remarks>
		/// Parameters with type &lt; <see cref="SkeinParameters.ParamTypeMessage"/> are processed before
		/// the message content, parameters with type &gt; <see cref="SkeinParameters.ParamTypeMessage"/>
		/// are processed after the message and prior to output.
		/// </remarks>
		public virtual SkeinParameters.Builder Set(int type, byte[] value) {
			if (value == null) {
				throw new System.ArgumentException("Parameter value must not be null.");
			}
			if ((type != ParamTypeKey) && (type < ParamTypeConfig || type >= ParamTypeOutput || type == ParamTypeMessage)) {
				throw new System.ArgumentException("Parameter types must be in the range 0,5..47,49..62.");
			}
			if (type == ParamTypeConfig) {
				throw new System.ArgumentException("Parameter type " + ParamTypeConfig + " is reserved for internal use.");
			}
			this.parameters.Put(Integers.ValueOf(type), value);
			return this;
		}

		/// <summary>Sets the <see cref="SkeinParameters.ParamTypeKey"/> parameter.</summary>
		public virtual SkeinParameters.Builder SetKey(byte[] key) {
			return Set(ParamTypeKey, key);
		}

		/// <summary>Sets the <see cref="SkeinParameters.ParamTypePersonalisation"/> parameter.</summary>
		public virtual SkeinParameters.Builder SetPersonalisation(byte[] personalisation) {
			return Set(ParamTypePersonalisation, personalisation);
		}

		/// <summary>
		/// Implements the recommended personalisation format for Skein defined in Section 4.11 of
		/// the Skein 1.3 specification.
		/// </summary>
		/// <param name="date">the date the personalised application of the Skein was defined.</param>
		/// <param name="emailAddress">the email address of the creation of the personalised application.</param>
		/// <param name="distinguisher">an arbitrary personalisation string distinguishing the application.</param>
		/// <returns>the current builder.</returns>
		/// <remarks>
		/// The format is <c>YYYYMMDD email@address distinguisher</c>, encoded to a byte
		/// sequence using UTF-8 encoding.
		/// </remarks>
		public virtual SkeinParameters.Builder SetPersonalisation(System.DateTime date, string emailAddress, string distinguisher) {
			Date date_ = Org.BouncyCastle.Sharpen.NetTypes.ToDate(date);
			try {
				ByteArrayOutputStream bout = new ByteArrayOutputStream();
				OutputStreamWriter @out = new OutputStreamWriter(bout, "UTF-8");
				DateFormat format = new SimpleDateFormat("yyyyMMdd");
				@out.Write(format.Format(date_));
				@out.Write(" ");
				@out.Write(emailAddress);
				@out.Write(" ");
				@out.Write(distinguisher);
				@out.Close();
				return Set(ParamTypePersonalisation, bout.ToByteArray());
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalStateException("Byte I/O failed", e);
			}
		}

		/// <summary>
		/// Implements the recommended personalisation format for Skein defined in Section 4.11 of
		/// the Skein 1.3 specification. You may need to use this method if the default locale
		/// doesn't use a Gregorian calender so that the GeneralizedTime produced is compatible implementations.
		/// </summary>
		/// <param name="date">the date the personalised application of the Skein was defined.</param>
		/// <param name="dateLocale">locale to be used for date interpretation.</param>
		/// <param name="emailAddress">the email address of the creation of the personalised application.</param>
		/// <param name="distinguisher">an arbitrary personalisation string distinguishing the application.</param>
		/// <returns>the current builder.</returns>
		/// <remarks>
		/// The format is <c>YYYYMMDD email@address distinguisher</c>, encoded to a byte
		/// sequence using UTF-8 encoding.
		/// </remarks>
		public virtual SkeinParameters.Builder SetPersonalisation(Date date, Locale dateLocale, string emailAddress, string distinguisher) {
			try {
				ByteArrayOutputStream bout = new ByteArrayOutputStream();
				OutputStreamWriter @out = new OutputStreamWriter(bout, "UTF-8");
				DateFormat format = new SimpleDateFormat("yyyyMMdd", dateLocale);
				@out.Write(format.Format(date));
				@out.Write(" ");
				@out.Write(emailAddress);
				@out.Write(" ");
				@out.Write(distinguisher);
				@out.Close();
				return Set(ParamTypePersonalisation, bout.ToByteArray());
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalStateException("Byte I/O failed", e);
			}
		}

		/// <summary>Sets the <see cref="SkeinParameters.ParamTypeKeyIdentifier"/> parameter.</summary>
		public virtual SkeinParameters.Builder SetPublicKey(byte[] publicKey) {
			return Set(ParamTypePublicKey, publicKey);
		}

		/// <summary>Sets the <see cref="SkeinParameters.ParamTypeKeyIdentifier"/> parameter.</summary>
		public virtual SkeinParameters.Builder SetKeyIdentifier(byte[] keyIdentifier) {
			return Set(ParamTypeKeyIdentifier, keyIdentifier);
		}

		/// <summary>Sets the <see cref="SkeinParameters.ParamTypeNonce"/> parameter.</summary>
		public virtual SkeinParameters.Builder SetNonce(byte[] nonce) {
			return Set(ParamTypeNonce, nonce);
		}

		/// <summary>
		/// Constructs a new <see cref="SkeinParameters"/> instance with the parameters provided to this
		/// builder.
		/// </summary>
		public virtual SkeinParameters Build() {
			return new SkeinParameters(parameters);
		}
	}
}
