module n8_gpio_sync (
    input  logic       clk,
    input  logic       rst_n,
    input  logic [3:0] pin_in,
    input  logic [7:0] trim_val,
    output logic [3:0] pin_sync,
    output logic [7:0] dbg_mask
);
    logic [3:0] stage1;
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            stage1 <= 4'h0;
            pin_sync <= 4'h0;
            dbg_mask <= 8'h00;
        end else begin
            stage1 <= pin_in;
            pin_sync <= stage1;
            dbg_mask <= {4'h0, stage1} ^ trim_val;
        end
    end
endmodule
