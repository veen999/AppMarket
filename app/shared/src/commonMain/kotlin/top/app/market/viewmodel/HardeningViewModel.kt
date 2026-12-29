package top.app.market.viewmodel

import androidx.compose.runtime.Immutable
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import top.app.market.domain.hardening.HardeningQuery
import top.app.market.domain.hardening.HardeningRecord
import top.app.market.domain.hardening.HardeningStats
import top.app.market.domain.hardening.HardeningStatus
import top.app.market.domain.model.market.AppSource
import top.app.market.domain.repository.HardeningRepository
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

@Immutable
data class HardeningUiState(
    val loading: Boolean = true,
    val loadingMore: Boolean = false,
    val stats: HardeningStats = HardeningStats(),
    /** 厂商筛选 chips：厂商名 to 数量（按数量降序，仓库已排好）。 */
    val vendors: List<Pair<String, Long>> = emptyList(),
    val items: List<HardeningRecord> = emptyList(),
    val endReached: Boolean = false,
    /** 默认只列已加固，可切换叠加伪/未检测到/未识别。 */
    val statuses: Set<HardeningStatus> = setOf(HardeningStatus.PROTECTED),
    val vendor: String? = null,
    val source: AppSource? = null,
    val keyword: String = "",
)

/**
 * 加固栏目：统计 + 厂商/来源/状态筛选 + 搜索，列表走仓库 SQL 分页
 * （[HardeningRepository.queryRecords] limit/offset），UI 不持有全量。
 */
class HardeningViewModel(
    private val repository: HardeningRepository,
) : ViewModel() {

    private val _uiState = MutableStateFlow(HardeningUiState())
    val uiState: StateFlow<HardeningUiState> = _uiState.asStateFlow()

    val queueState = repository.queueState
    val settings = repository.settings

    fun setPaused(value: Boolean) {
        viewModelScope.launch { repository.setPaused(value) }
    }

    private var loadJob: Job? = null
    private var keywordJob: Job? = null
    private var generation = 0

    init {
        refresh()
        // 队列跑空 / 记录总数变化时刷新统计与首屏（扫描/导入/清空后自动跟上）
        viewModelScope.launch {
            repository.queueState.collectLatest { queue ->
                if (queue.pending == 0 && queue.running == 0 && queue.doneThisSession > 0) {
                    delay(300L)
                    refresh()
                }
            }
        }
        viewModelScope.launch {
            repository.recordCount.collectLatest {
                delay(300L)
                refreshStats()
            }
        }
    }

    fun refresh() {
        val gen = ++generation
        loadJob?.cancel()
        loadJob = viewModelScope.launch {
            _uiState.update { it.copy(loading = it.items.isEmpty()) }
            val state = _uiState.value
            val stats = runCatchingCancellable { repository.stats() }.getOrDefault(state.stats)
            val vendors = runCatchingCancellable { repository.vendorCounts() }
                .getOrDefault(state.vendors)
            val page = runCatchingCancellable {
                repository.queryRecords(state.toQuery(offset = 0))
            }.getOrDefault(emptyList())
            if (gen != generation) return@launch
            _uiState.update {
                it.copy(
                    loading = false,
                    loadingMore = false,
                    stats = stats,
                    vendors = vendors,
                    items = page,
                    endReached = page.size < PAGE_SIZE,
                )
            }
        }
    }

    private fun refreshStats() {
        viewModelScope.launch {
            val stats = runCatchingCancellable { repository.stats() }.getOrNull() ?: return@launch
            val vendors = runCatchingCancellable { repository.vendorCounts() }.getOrNull()
            _uiState.update {
                it.copy(stats = stats, vendors = vendors ?: it.vendors)
            }
        }
    }

    fun loadMore() {
        val state = _uiState.value
        if (state.loading || state.loadingMore || state.endReached) return
        val gen = generation
        _uiState.update { it.copy(loadingMore = true) }
        viewModelScope.launch {
            val page = runCatchingCancellable {
                repository.queryRecords(state.toQuery(offset = state.items.size))
            }.getOrDefault(emptyList())
            if (gen != generation) return@launch
            _uiState.update {
                // 按缓存键去重，防扫描落库期间分页错位出现重复行
                val known = it.items.mapTo(mutableSetOf()) { record -> record.key }
                it.copy(
                    loadingMore = false,
                    items = it.items + page.filter { record -> record.key !in known },
                    endReached = page.size < PAGE_SIZE,
                )
            }
        }
    }

    fun toggleStatus(status: HardeningStatus) {
        val current = _uiState.value.statuses
        val next = if (status in current) current - status else current + status
        if (next.isEmpty()) return
        _uiState.update { it.copy(statuses = next, items = emptyList()) }
        refresh()
    }

    fun selectVendor(vendor: String?) {
        if (_uiState.value.vendor == vendor) return
        _uiState.update { it.copy(vendor = vendor, items = emptyList()) }
        refresh()
    }

    fun selectSource(source: AppSource?) {
        if (_uiState.value.source == source) return
        _uiState.update { it.copy(source = source, items = emptyList()) }
        refresh()
    }

    fun setKeyword(keyword: String) {
        _uiState.update { it.copy(keyword = keyword) }
        keywordJob?.cancel()
        keywordJob = viewModelScope.launch {
            delay(300L)
            _uiState.update { it.copy(items = emptyList()) }
            refresh()
        }
    }

    private fun HardeningUiState.toQuery(offset: Int) = HardeningQuery(
        statuses = statuses,
        vendor = vendor,
        source = source,
        keyword = keyword.trim(),
        limit = PAGE_SIZE,
        offset = offset,
    )

    companion object {
        const val PAGE_SIZE = 60
    }
}
