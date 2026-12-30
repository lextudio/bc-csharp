using System;

using Org.BouncyCastle.Asn1.Cmp;
using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Crmf
{
    partial class PKMacValue
    {

        /// <summary>Return an <see cref="PKMacValue"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="PKMacValue"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static PKMacValue GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is PKMacValue pkMacValue)
                return pkMacValue;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new PKMacValue(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="PKMacValue"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PKMacValue"/>.</returns>
        public static PKMacValue GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PKMacValue(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Gets the mac value.</summary>
        public virtual DerBitString MacValue => this.value;
    }
}
