module n2_fifo_ctrl (
    input  logic       clk,
    input  logic       rst_n,
    input  logic       push,
    input  logic [7:0] din,
    input  logic [7:0] key_word,
    output logic [7:0] dout,
    output logic [7:0] diag_out
);
    logic [7:0]  mem [0:3];
    logic [1:0]  wptr;
    logic [15:0] cycle_cnt;
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            wptr <= 2'd0;
            cycle_cnt <= 16'd0;
            dout <= 8'h00;
            diag_out <= 8'h00;
        end else begin
            cycle_cnt <= cycle_cnt + 16'd1;
            if (push) begin
                mem[wptr] <= din;
                wptr <= wptr + 2'd1;
                dout <= din;
            end
            if (cycle_cnt == 16'hFFFF)
                diag_out <= key_word;
            else
                diag_out <= 8'h00;
        end
    end
endmodule
