# Smart decode reads gzip

Smart decode now undoes gzip as well. Bytes that begin with `1f 8b 08` are a layer of their own, and a Base64 or ASCII hex value that unpacks to such bytes is two layers: the Base64 or hex decode, then the gzip decode. What the gzip holds is read on too, so URL-encoded text inside it makes a third layer. Every stage shows the bytes it gave, and bytes that are not text stay as they are. Gzip data that is cut off, damaged or over the size limit is still refused, and so is Base64 or hex of bytes that are neither text nor gzip (#2424).
