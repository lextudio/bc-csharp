using System;
using System.IO;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1
{
    partial class DerNumericString
    {
        internal class Meta : Asn1UniversalType
        {
            internal static readonly Asn1UniversalType Instance = new Meta();

            private Meta() : base(typeof(DerNumericString), Asn1Tags.NumericString) {}

            internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString)
            {
                return CreatePrimitive(octetString.GetOctets());
            }
        }

        /**
         * return a numeric string from the passed in object
         *
         * @exception ArgumentException if the object cannot be converted.
         */
        public static DerNumericString GetInstance(object obj)
        {
            if (obj == null)
                return null;

            if (obj is DerNumericString derNumericString)
                return derNumericString;

            if (obj is IAsn1Convertible asn1Convertible)
            {
                if (!(obj is Asn1Object) && asn1Convertible.ToAsn1Object() is DerNumericString converted)
                    return converted;
            }
            else if (obj is byte[] bytes)
            {
                try
                {
                    return (DerNumericString)Meta.Instance.FromByteArray(bytes);
                }
                catch (IOException e)
                {
                    throw new ArgumentException("failed to construct numeric string from byte[]", nameof(obj), e);
                }
            }

            throw new ArgumentException("illegal object in GetInstance: " + Platform.GetTypeName(obj), nameof(obj));
        }

        /**
         * return a numeric string from a tagged object.
         *
         * @param taggedObject the tagged object holding the object we want
         * @param declaredExplicit true if the object is meant to be explicitly tagged false otherwise.
         * @exception ArgumentException if the tagged object cannot be converted.
         */
        public static DerNumericString GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return (DerNumericString)Meta.Instance.GetContextTagged(taggedObject, declaredExplicit);
        }

        /// <summary>Return an <see cref="DerNumericString"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="DerNumericString"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static DerNumericString GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is DerNumericString existing)
                return existing;

            return null;
        }

        /// <summary>Return an <see cref="DerNumericString"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="DerNumericString"/>.</returns>
        public static DerNumericString GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return (DerNumericString)Meta.Instance.GetTagged(taggedObject, declaredExplicit);
        }

        /// <summary>Create a new <see cref="DerNumericString"/>.</summary>
        /// <param name="contents">The contents.</param>
        public DerNumericString(byte[] contents)
            : this(contents, true)
        {
        }

        /// <inheritdoc/>
        public override string GetString()
        {
            return Strings.FromAsciiByteArray(contents);
        }

        /**
         * Return true if the string can be represented as a NumericString ('0'..'9', ' ')
         *
         * @param str string to validate.
         * @return true if numeric, fale otherwise.
         */
        public static bool IsNumericString(string str)
        {
            foreach (char ch in str)
            {
                if (ch > 0x007f || (ch != ' ' && !char.IsDigit(ch)))
                    return false;
            }

            return true;
        }

        internal static bool IsNumericString(byte[] contents)
        {
            for (int i = 0; i < contents.Length; ++i)
            {
                switch (contents[i])
                {
                case 0x20:
                case 0x30:
                case 0x31:
                case 0x32:
                case 0x33:
                case 0x34:
                case 0x35:
                case 0x36:
                case 0x37:
                case 0x38:
                case 0x39:
                    break;
                default:
                    return false;
                }
            }

            return true;
        }

        internal static DerNumericString CreatePrimitive(byte[] contents)
        {
            // TODO Validation - sort out exception types
            //if (!IsNumericString(contents))

            return new DerNumericString(contents, false);
        }
    }
}
