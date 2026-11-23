package com.holin.android.hardening.resources

import java.lang.reflect.InvocationTargetException
import java.util.ServiceConfigurationError
import javax.imageio.ImageReader
import javax.imageio.ImageWriter
import javax.imageio.spi.IIORegistry
import javax.imageio.spi.IIOServiceProvider
import javax.imageio.spi.ImageReaderSpi
import javax.imageio.spi.ImageWriterSpi

/** Resolves the pinned runtime codec independently of ImageIO's first-use context class loader. */
internal object HardeningImageCodecs {
    // Keep webp-imageio off kotlin-dsl's compile classpath: its Kotlin metadata is newer.
    private val readerClass by lazy {
        Class.forName("com.luciad.imageio.webp.WebPImageReaderSpi", true, javaClass.classLoader)
            .asSubclass(ImageReaderSpi::class.java)
    }
    private val writerClass by lazy {
        Class.forName("com.luciad.imageio.webp.WebPImageWriterSpi", true, javaClass.classLoader)
            .asSubclass(ImageWriterSpi::class.java)
    }

    fun webpReader(): ImageReader = codecAccess("reader initialization") {
        providers().first.createReaderInstance()
    }

    fun webpWriter(): ImageWriter = codecAccess("writer initialization") {
        providers().second.createWriterInstance()
    }

    private fun providers(): Pair<ImageReaderSpi, ImageWriterSpi> {
        val registry = IIORegistry.getDefaultInstance()
        // Registry instances can differ by execution context. Check the actual registry each time,
        // and use Class identity so another project's same-named provider cannot be selected.
        return synchronized(registry) {
            provider(registry, readerClass, ImageReaderSpi::class.java) to
                provider(registry, writerClass, ImageWriterSpi::class.java)
        }
    }

    private fun <T : IIOServiceProvider> provider(registry: IIORegistry, type: Class<out T>, category: Class<T>): T =
        registry.getServiceProviderByClass(type) ?: type.getDeclaredConstructor().newInstance().also {
            registry.registerServiceProvider(it, category)
        }

    private fun <T> codecAccess(operation: String, action: () -> T): T = try {
        action()
    } catch (failure: Exception) {
        val cause = if (failure is InvocationTargetException) failure.targetException else failure
        throw ImageCodecUnavailableException(operation, cause)
    } catch (failure: LinkageError) {
        throw ImageCodecUnavailableException(operation, failure)
    } catch (failure: ServiceConfigurationError) {
        throw ImageCodecUnavailableException(operation, failure)
    }
}

internal class ImageCodecUnavailableException(operation: String, cause: Throwable) : IllegalStateException(
    "Hardening image codec unavailable during $operation. Check the webp-imageio runtime dependency " +
        "and native library support for ${System.getProperty("os.name")}/${System.getProperty("os.arch")}. " +
        "This is a codec environment failure, not an unsupported image format.",
    cause,
)

/** Invalid images may be ineligible; missing or broken runtime codecs must fail with their cause. */
internal fun <T> Result<T>.getOrNullUnlessCodecUnavailable(): T? = getOrElse { failure ->
    when (failure) {
        is ImageCodecUnavailableException -> throw failure
        is LinkageError, is ServiceConfigurationError -> throw ImageCodecUnavailableException("image processing", failure)
        else -> null
    }
}
