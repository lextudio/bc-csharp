using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class Extension
    {
        private static readonly DerBoolean DefaultCritical = DerBoolean.False;

        /// <summary>Return an <see cref="Extension"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Extension"/>.</returns>
        public static Extension GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Extension(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="Extension"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="Extension"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static Extension GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is Extension existing)
                return existing;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new Extension(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="Extension"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Extension"/>.</returns>
        public static Extension GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Extension(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Return the x 509 extension.</summary>
        public X509Extension GetX509Extension() => new X509Extension(critical, value);

        internal static Asn1Object ConvertValueToObject(Asn1OctetString extnValue)
        {
            try
            {
                return Asn1Object.FromByteArray(extnValue.GetOctets());
            }
            catch (Exception e)
            {
                throw new ArgumentException("can't convert extension", e);
            }
        }
    }
}
