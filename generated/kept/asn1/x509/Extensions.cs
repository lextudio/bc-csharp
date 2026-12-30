using System;
using System.Collections.Generic;

using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Collections;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class Extensions
    {

        /// <summary>Return an <see cref="Extensions"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="Extensions"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static Extensions GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is Extensions existing)
                return existing;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new Extensions(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="Extensions"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Extensions"/>.</returns>
        public static Extensions GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Extensions(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
