package io.github.wonceylan.wishghost.program

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File

/**
 * Guarded Program 触发器持久化接口（与 Android 文件系统解耦，便于 JVM 单测）。
 */
interface ProgramTriggerStore {
    fun save(trigger: StoredProgramTrigger): StoredProgramTrigger
    fun get(triggerId: String): StoredProgramTrigger?
    fun list(): List<StoredProgramTrigger>
    fun listByProgram(programName: String): List<StoredProgramTrigger> =
        list().filter { it.programName == programName }
    fun delete(triggerId: String): Boolean
    fun deleteByProgram(programName: String): List<StoredProgramTrigger>
}

class InMemoryProgramTriggerStore : ProgramTriggerStore {
    private val lock = Any()
    private val map = LinkedHashMap<String, StoredProgramTrigger>()

    override fun save(trigger: StoredProgramTrigger): StoredProgramTrigger = synchronized(lock) {
        map[trigger.triggerId] = trigger
        trigger
    }

    override fun get(triggerId: String): StoredProgramTrigger? = synchronized(lock) {
        map[triggerId]
    }

    override fun list(): List<StoredProgramTrigger> = synchronized(lock) {
        map.values.sortedWith(compareBy<StoredProgramTrigger> { it.programName }.thenBy { it.triggerId })
    }

    override fun delete(triggerId: String): Boolean = synchronized(lock) {
        map.remove(triggerId) != null
    }

    override fun deleteByProgram(programName: String): List<StoredProgramTrigger> = synchronized(lock) {
        val removed = map.values.filter { it.programName == programName }
        removed.forEach { map.remove(it.triggerId) }
        removed
    }
}

@Serializable
private data class TriggerStoreEnvelope(
    val version: Int = 1,
    val triggers: List<StoredProgramTrigger> = emptyList(),
)

/**
 * 本地文件持久化实现：存为 `<directory>/triggers.json`，采用临时文件原子替换。
 */
class FileProgramTriggerStore(
    private val directory: File,
) : ProgramTriggerStore {

    private val lock = Any()
    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
        ignoreUnknownKeys = true
    }

    override fun save(trigger: StoredProgramTrigger): StoredProgramTrigger = synchronized(lock) {
        require(ProgramTriggerParser.isValidTriggerId(trigger.triggerId)) {
            "非法 trigger_id: ${trigger.triggerId}"
        }
        val map = loadMapUnsafe()
        map[trigger.triggerId] = trigger
        persistMapUnsafe(map)
        trigger
    }

    override fun get(triggerId: String): StoredProgramTrigger? = synchronized(lock) {
        if (!ProgramTriggerParser.isValidTriggerId(triggerId)) return null
        loadMapUnsafe()[triggerId]
    }

    override fun list(): List<StoredProgramTrigger> = synchronized(lock) {
        loadMapUnsafe().values
            .sortedWith(compareBy<StoredProgramTrigger> { it.programName }.thenBy { it.triggerId })
    }

    override fun delete(triggerId: String): Boolean = synchronized(lock) {
        if (!ProgramTriggerParser.isValidTriggerId(triggerId)) return false
        val map = loadMapUnsafe()
        val removed = map.remove(triggerId) != null
        if (removed) {
            persistMapUnsafe(map)
        }
        removed
    }

    override fun deleteByProgram(programName: String): List<StoredProgramTrigger> = synchronized(lock) {
        val map = loadMapUnsafe()
        val removed = map.values.filter { it.programName == programName }
        if (removed.isNotEmpty()) {
            removed.forEach { map.remove(it.triggerId) }
            persistMapUnsafe(map)
        }
        removed
    }

    private fun storeFile(): File = File(directory, FILE_NAME)

    private fun loadMapUnsafe(): LinkedHashMap<String, StoredProgramTrigger> {
        val file = storeFile()
        if (!file.exists() || !file.isFile) return LinkedHashMap()
        val envelope = runCatching {
            json.decodeFromString<TriggerStoreEnvelope>(file.readText(Charsets.UTF_8))
        }.getOrNull() ?: return LinkedHashMap()
        val out = LinkedHashMap<String, StoredProgramTrigger>(envelope.triggers.size)
        for (item in envelope.triggers) {
            out[item.triggerId] = item
        }
        return out
    }

    private fun persistMapUnsafe(map: Map<String, StoredProgramTrigger>) {
        if (!directory.exists()) {
            directory.mkdirs()
        }
        val target = storeFile()
        val tmp = File(directory, "$FILE_NAME.tmp")
        val content = json.encodeToString(
            TriggerStoreEnvelope(
                version = 1,
                triggers = map.values.sortedBy { it.triggerId },
            ),
        )
        tmp.writeText(content, Charsets.UTF_8)
        if (!tmp.renameTo(target)) {
            target.writeText(content, Charsets.UTF_8)
            tmp.delete()
        }
    }

    companion object {
        const val FILE_NAME = "triggers.json"
    }
}
