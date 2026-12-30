namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using Integers = Org.BouncyCastle.Utilities.Integers;

/*
 * Parameters for the Skein hash function - a series of byte[] strings identified by integer tags.
 * <p>
 * Parameterised Skein can be used for:
 * <ul>
 * <li>MAC generation, by providing a {@link SkeinParameters.Builder#setKey(byte[]) key}.</li>
 * <li>Randomised hashing, by providing a {@link SkeinParameters.Builder#setNonce(byte[]) nonce}.</li>
 * <li>A hash function for digital signatures, associating a
 * {@link SkeinParameters.Builder#setPublicKey(byte[]) public key} with the message digest.</li>
 * <li>A key derivation function, by providing a
 * {@link SkeinParameters.Builder#setKeyIdentifier(byte[]) key identifier}.</li>
 * <li>Personalised hashing, by providing a
 * {@link SkeinParameters.Builder#setPersonalisation(Date, String, String) recommended format} or
 * {@link SkeinParameters.Builder#setPersonalisation(byte[]) arbitrary} personalisation string.</li>
 * </ul>
 *
 * @see SkeinEngine
 * @see SkeinDigest
 * @see SkeinMac
 */
public partial class SkeinParameters : ICipherParameters {
	/*
	 * The parameter type for a secret key, supporting MAC or KDF functions: {@value
	 * #PARAM_TYPE_KEY}.
	 */
	public const int PARAM_TYPE_KEY = 0;

	/*
	 * The parameter type for the Skein configuration block: {@value #PARAM_TYPE_CONFIG}.
	 */
	public const int PARAM_TYPE_CONFIG = 4;

	/*
	 * The parameter type for a personalisation string: {@value #PARAM_TYPE_PERSONALISATION}.
	 */
	public const int PARAM_TYPE_PERSONALISATION = 8;

	/*
	 * The parameter type for a public key: {@value #PARAM_TYPE_PUBLIC_KEY}.
	 */
	public const int PARAM_TYPE_PUBLIC_KEY = 12;

	/*
	 * The parameter type for a key identifier string: {@value #PARAM_TYPE_KEY_IDENTIFIER}.
	 */
	public const int PARAM_TYPE_KEY_IDENTIFIER = 16;

	/*
	 * The parameter type for a nonce: {@value #PARAM_TYPE_NONCE}.
	 */
	public const int PARAM_TYPE_NONCE = 20;

	/*
	 * The parameter type for the message: {@value #PARAM_TYPE_MESSAGE}.
	 */
	public const int PARAM_TYPE_MESSAGE = 48;

	/*
	 * The parameter type for the output transformation: {@value #PARAM_TYPE_OUTPUT}.
	 */
	public const int PARAM_TYPE_OUTPUT = 63;

	private Hashtable<object, object> parameters;

	public SkeinParameters() : this(new Hashtable<object, object>()) {
	}

	private SkeinParameters(Hashtable<object, object> parameters) {
		this.parameters = parameters;
	}

	/*
	 * Obtains a map of type (Integer) to value (byte[]) for the parameters tracked in this object.
	 */
	public virtual System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> GetParameters() {
		return Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(parameters);
	}

	/*
	 * Obtains the value of the {@link #PARAM_TYPE_KEY key parameter}, or <code>null</code> if not
	 * set.
	 */
	public virtual byte[] GetKey() {
		return (byte[])parameters.Get(Integers.ValueOf(PARAM_TYPE_KEY));
	}

	/*
	 * Obtains the value of the {@link #PARAM_TYPE_PERSONALISATION personalisation parameter}, or
	 * <code>null</code> if not set.
	 */
	public virtual byte[] GetPersonalisation() {
		return (byte[])parameters.Get(Integers.ValueOf(PARAM_TYPE_PERSONALISATION));
	}

	/*
	 * Obtains the value of the {@link #PARAM_TYPE_PUBLIC_KEY public key parameter}, or
	 * <code>null</code> if not set.
	 */
	public virtual byte[] GetPublicKey() {
		return (byte[])parameters.Get(Integers.ValueOf(PARAM_TYPE_PUBLIC_KEY));
	}

	/*
	 * Obtains the value of the {@link #PARAM_TYPE_KEY_IDENTIFIER key identifier parameter}, or
	 * <code>null</code> if not set.
	 */
	public virtual byte[] GetKeyIdentifier() {
		return (byte[])parameters.Get(Integers.ValueOf(PARAM_TYPE_KEY_IDENTIFIER));
	}

	/*
	 * Obtains the value of the {@link #PARAM_TYPE_NONCE nonce parameter}, or <code>null</code> if
	 * not set.
	 */
	public virtual byte[] GetNonce() {
		return (byte[])parameters.Get(Integers.ValueOf(PARAM_TYPE_NONCE));
	}

	/*
	 * A builder for {@link SkeinParameters}.
	 */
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

		/*
		 * Sets a parameters to apply to the Skein hash function.<br>
		 * Parameter types must be in the range 0,5..62, and cannot use the value {@link
		 * #PARAM_TYPE_MESSAGE} (reserved for message body).
		 * <p>
		 * Parameters with type &lt; {@link #PARAM_TYPE_MESSAGE} are processed before
		 * the message content, parameters with type &gt; {@link #PARAM_TYPE_MESSAGE}
		 * are processed after the message and prior to output.
		 *
		 * @param type  the type of the parameter, in the range 5..62.
		 * @param value the byte sequence of the parameter.
		 * @return the current builder instance.
		 */
		public virtual SkeinParameters.Builder Set(int type, byte[] value) {
			if (value == null) {
				throw new System.ArgumentException("Parameter value must not be null.");
			}
			if ((type != PARAM_TYPE_KEY) && (type < PARAM_TYPE_CONFIG || type >= PARAM_TYPE_OUTPUT || type == PARAM_TYPE_MESSAGE)) {
				throw new System.ArgumentException("Parameter types must be in the range 0,5..47,49..62.");
			}
			if (type == PARAM_TYPE_CONFIG) {
				throw new System.ArgumentException("Parameter type " + PARAM_TYPE_CONFIG + " is reserved for internal use.");
			}
			this.parameters.Put(Integers.ValueOf(type), value);
			return this;
		}

		/*
		 * Sets the {@link #PARAM_TYPE_KEY} parameter.
		 */
		public virtual SkeinParameters.Builder SetKey(byte[] key) {
			return Set(PARAM_TYPE_KEY, key);
		}

		/*
		 * Sets the {@link #PARAM_TYPE_PERSONALISATION} parameter.
		 */
		public virtual SkeinParameters.Builder SetPersonalisation(byte[] personalisation) {
			return Set(PARAM_TYPE_PERSONALISATION, personalisation);
		}

		/*
		 * Implements the recommended personalisation format for Skein defined in Section 4.11 of
		 * the Skein 1.3 specification.
		 * <p>
		 * The format is <code>YYYYMMDD email@address distinguisher</code>, encoded to a byte
		 * sequence using UTF-8 encoding.
		 *
		 * @param date          the date the personalised application of the Skein was defined.
		 * @param emailAddress  the email address of the creation of the personalised application.
		 * @param distinguisher an arbitrary personalisation string distinguishing the application.
		 * @return the current builder.
		 */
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
				return Set(PARAM_TYPE_PERSONALISATION, bout.ToByteArray());
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalStateException("Byte I/O failed", e);
			}
		}

		/*
		 * Implements the recommended personalisation format for Skein defined in Section 4.11 of
		 * the Skein 1.3 specification. You may need to use this method if the default locale
		 * doesn't use a Gregorian calender so that the GeneralizedTime produced is compatible implementations.
		 * <p>
		 * The format is <code>YYYYMMDD email@address distinguisher</code>, encoded to a byte
		 * sequence using UTF-8 encoding.
		 *
		 * @param date          the date the personalised application of the Skein was defined.
		 * @param dateLocale    locale to be used for date interpretation.
		 * @param emailAddress  the email address of the creation of the personalised application.
		 * @param distinguisher an arbitrary personalisation string distinguishing the application.
		 * @return the current builder.
		 */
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
				return Set(PARAM_TYPE_PERSONALISATION, bout.ToByteArray());
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalStateException("Byte I/O failed", e);
			}
		}

		/*
		 * Sets the {@link SkeinParameters#PARAM_TYPE_KEY_IDENTIFIER} parameter.
		 */
		public virtual SkeinParameters.Builder SetPublicKey(byte[] publicKey) {
			return Set(PARAM_TYPE_PUBLIC_KEY, publicKey);
		}

		/*
		 * Sets the {@link SkeinParameters#PARAM_TYPE_KEY_IDENTIFIER} parameter.
		 */
		public virtual SkeinParameters.Builder SetKeyIdentifier(byte[] keyIdentifier) {
			return Set(PARAM_TYPE_KEY_IDENTIFIER, keyIdentifier);
		}

		/*
		 * Sets the {@link SkeinParameters#PARAM_TYPE_NONCE} parameter.
		 */
		public virtual SkeinParameters.Builder SetNonce(byte[] nonce) {
			return Set(PARAM_TYPE_NONCE, nonce);
		}

		/*
		 * Constructs a new {@link SkeinParameters} instance with the parameters provided to this
		 * builder.
		 */
		public virtual SkeinParameters Build() {
			return new SkeinParameters(parameters);
		}
	}
}
